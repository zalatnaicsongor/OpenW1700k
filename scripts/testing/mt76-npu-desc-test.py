#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise NPU descriptor helpers from a prepared (fully patched) mt76 tree.

Run with Python 3 and a host C compiler:
  python3 scripts/testing/mt76-npu-desc-test.py /path/to/patched/mt76

The harness extracts the real C validator and descriptor definitions. Kernel
queue and DMA operations are replaced with minimal host-side shims; this is
an offline functional regression test, not a DMA/memory-model or driver test.
"""

import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def extract(source, start, end):
    return start + source.split(start, 1)[1].split(end, 1)[0] + end


def rx_harness(header, npu):
    masks = "\n".join(
        line for line in header.splitlines()
        if line.startswith("#define NPU_RX_DMA_")
    )
    invariant = re.search(
        r"static_assert\(!\(NPU_RX_DMA_PKT_COUNT_MASK & NPU_RX_DMA_PKT_ID_MASK\)\);",
        header
    )
    if invariant is None:
        raise ValueError("Missing RX count/ordinal non-overlap invariant")
    max_segs = re.search(r"^#define MT76_NPU_RX_MAX_SEGS\s+\d+$", npu, re.M)[0]
    desc = extract(header, "struct airoha_npu_rx_dma_desc {", "} __packed;")
    validator = extract(npu, "static int mt76_npu_rx_check(", "\n}")
    return (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>

typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define __packed __attribute__((packed))
#define BIT(n) (UINT32_C(1) << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(mask, v) (((v) & (mask)) >> __builtin_ctz(mask))
#define READ_ONCE(v) (v)
#define dma_rmb() ((void)0)
#undef static_assert
#define static_assert(cond) _Static_assert(cond, #cond)
#define MAX_SKB_FRAGS 17
"""
        + "\n" + masks + "\n" + invariant[0] + "\n"
        + max_segs + "\n" + desc
        + r"""

struct mt76_queue_entry {
    u16 dma_len[1];
};
struct mt76_queue {
    void *desc;
    int tail, ndesc, queued;
    struct mt76_queue_entry *entry;
};
"""
        + "\n" + validator
        + r"""

enum { RING_N = 8, SEG_LEN = 256, BUFFER_LEN = 1800 };
static struct airoha_npu_rx_dma_desc ring[RING_N];
static struct mt76_queue_entry entry[RING_N];
static struct mt76_queue q = {
    .desc = ring, .ndesc = RING_N, .entry = entry
};
static u16 lens[MT76_NPU_RX_MAX_SEGS];
static u32 info;

/* Independent firmware ABI encoder: don't derive shifts from driver masks. */
static u32 vendor_meta(unsigned int count, unsigned int ordinal)
{
    return (count << 29) | (ordinal << 26) | UINT32_C(0x015abcde);
}

static u32 vendor_ctrl(unsigned int len, unsigned int total, bool last)
{
    return (last ? BIT(29) : 0) | (total << 15) | (len << 1) | BIT(0);
}

static unsigned int slot(unsigned int ordinal)
{
    return (q.tail + ordinal - 1) % RING_N;
}

static void setup(unsigned int count, unsigned int tail)
{
    memset(ring, 0, sizeof(ring));
    memset(lens, 0, sizeof(lens));
    info = 0;
    q.tail = tail;
    q.queued = count;
    for (unsigned int i = 0; i < RING_N; i++)
        entry[i].dma_len[0] = BUFFER_LEN;
    for (unsigned int i = 1; i <= count; i++) {
        ring[slot(i)].ctrl = vendor_ctrl(SEG_LEN, count * SEG_LEN, i == count);
        ring[slot(i)].info = vendor_meta(count, i);
    }
}

static int check(void)
{
    return mt76_npu_rx_check(&q, lens, &info);
}

int main(void)
{
    unsigned int tested = 0;
    /* Exercise every ordinal bit combination independently of validator. */
    for (unsigned int count = 0; count <= 7; count++)
        for (unsigned int ordinal = 0; ordinal <= 7; ordinal++) {
            u32 meta = vendor_meta(count, ordinal);
            assert(FIELD_GET(NPU_RX_DMA_PKT_COUNT_MASK, meta) == count);
            assert(FIELD_GET(NPU_RX_DMA_PKT_ID_MASK, meta) == ordinal);
            tested++;
        }

    /* Every legal scatter count, every starting slot including wraps. */
    for (unsigned int count = 2; count <= 7; count++)
        for (unsigned int tail = 0; tail < RING_N; tail++) {
            setup(count, tail);
            assert(check() == (int)count);
            assert(info == vendor_meta(count, 1));
            for (unsigned int i = 0; i < count; i++)
                assert(lens[i] == SEG_LEN);
            tested++;
        }

    /* Ordinary one-fragment frames bypass scatter metadata. */
    for (unsigned int tail = 0; tail < RING_N; tail++) {
        setup(1, tail);
        ring[slot(1)].info = UINT32_C(0x015abcde);
        assert(check() == 1 && lens[0] == SEG_LEN);
        assert(info == UINT32_C(0x015abcde));
        tested++;
    }

    /* Malformed and incomplete scatter chains, all valid counts. */
    for (unsigned int count = 2; count <= 7; count++) {
        setup(count, RING_N - 1);
        ring[slot(1)].info = vendor_meta(0, 1);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(1)].info = vendor_meta(1, 1);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(2)].info = vendor_meta(count, 1); /* repeated ordinal */
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(1)].ctrl |= BIT(29); /* early LAST */
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(count)].ctrl &= ~BIT(29); /* missing LAST */
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(count)].ctrl = vendor_ctrl(SEG_LEN - 1, count * SEG_LEN, true);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(count)].ctrl = vendor_ctrl(SEG_LEN + 1, count * SEG_LEN, true);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(2)].ctrl &= ~BIT(0);
        assert(check() == -EAGAIN);
        setup(count, RING_N - 1);
        ring[slot(1)].ctrl &= ~BIT(0);
        assert(check() == -EBUSY);
        setup(count, RING_N - 1);
        q.queued = count - 1;
        assert(check() == -EAGAIN);
        setup(count, RING_N - 1);
        ring[slot(2)].ctrl = vendor_ctrl(SEG_LEN, count * SEG_LEN + 1, count == 2);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        ring[slot(2)].ctrl = vendor_ctrl(0, count * SEG_LEN, count == 2);
        assert(check() == -EINVAL);
        setup(count, RING_N - 1);
        entry[slot(2)].dma_len[0] = SEG_LEN - 1;
        assert(check() == -EINVAL);
        tested += 13;
    }
    printf("RX: %u descriptor/chain cases passed\n", tested);
    return 0;
}
"""
    )


def run_fixture(label, source, tmp):
    c_file = tmp / f"{label}.c"
    exe = tmp / label
    c_file.write_text(source)
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(
        cc + ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
              str(c_file), "-o", str(exe)], check=True,
    )
    subprocess.run([str(exe)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mt76", type=Path, help="fully patched mt76 source tree")
    args = parser.parse_args()
    header = (args.mt76 / "airoha_offload.h").read_text()
    npu = (args.mt76 / "npu.c").read_text()
    with tempfile.TemporaryDirectory(prefix="mt76-npu-desc-test-") as path:
        run_fixture("rx", rx_harness(header, npu), Path(path))


if __name__ == "__main__":
    main()
