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
    u16 npu_rx_copy_limit;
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
    /* The exact 7.7 EN7581 MT7996 writer caps its completed DMA copy at
     * 1792 per segment, while the descriptor can advertise a larger length.
     * Other variants retain the existing capacity bound. */
    for (unsigned int capped = 0; capped < 2; capped++)
        for (unsigned int tail = 0; tail < RING_N; tail++) {
            q.npu_rx_copy_limit = capped ? 1792 : 0;
            for (unsigned int len = 1789; len <= 1801; len++) {
                setup(1, tail);
                ring[slot(1)].ctrl = vendor_ctrl(len, len, true);
                bool good = len <= (capped ? 1792 : BUFFER_LEN);
                assert(check() == (good ? 1 : -EINVAL));
                if (good)
                    assert(lens[0] == len);
                tested++;
            }
            /* The ceiling is per segment, not a per-packet maximum. */
            for (unsigned int count = 2; count <= 7; count++)
                for (unsigned int bad_at = 0; bad_at <= count; bad_at++) {
                    setup(count, tail);
                    unsigned total = count * 1792 + (bad_at != 0);
                    for (unsigned i = 1; i <= count; i++)
                        ring[slot(i)].ctrl = vendor_ctrl(1792 + (i == bad_at),
                                                        total, i == count);
                    assert(check() == ((capped && bad_at) ? -EINVAL : (int)count));
                    tested++;
                }
        }
    q.npu_rx_copy_limit = 0;
    printf("RX: %u descriptor/chain cases passed\n", tested);
    return 0;
}
"""
    )


def tx_harness(header, npu, dma):
    masks = "\n".join(
        line for line in header.splitlines()
        if line.startswith(("#define NPU_TX_DMA_", "#define NPU_TXWI_LEN"))
    )
    desc = extract(header, "struct airoha_npu_tx_dma_desc {", "} __packed;")
    add_buf = extract(npu, "int mt76_npu_dma_add_buf(", "\n}")
    kick = extract(dma, "static void\nmt76_dma_kick_queue(", "\n}")
    return (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define __packed __attribute__((packed))
#define BIT(n) (UINT32_C(1) << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_PREP(mask, v) (((u32)(v) << __builtin_ctz(mask)) & (mask))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
"""
        + "\n" + masks + "\n" + desc
        + r"""

struct mt76_driver_ops { unsigned int txwi_size; };
struct mt76_dev { struct mt76_driver_ops *drv; };
struct mt76_phy { struct mt76_dev *dev; };
struct sk_buff { unsigned int len; };
struct mt76_queue_buf { u64 addr; };
struct mt76_queue_entry {
    bool skip_buf0, skip_buf1;
    void *txwi;
    struct sk_buff *skb;
    u16 wcid;
};
struct mt76_queue {
    void *desc;
    int head, ndesc, queued;
    struct mt76_queue_entry *entry;
    u16 *emi_cpu_idx;
    bool emi;
    unsigned int cpu_idx;
};

enum { RING_N = 4 };
static struct airoha_npu_tx_dma_desc ring[RING_N];
static struct mt76_queue_entry entry[RING_N];
static struct airoha_npu_tx_dma_desc *target;
static u8 txwi[256];
static unsigned int expected_txwi_len;
static u32 expected_addr, expected_ctrl;
static unsigned int stage;

static void mock_dma_wmb(void)
{
    /* At the barrier, the payload pointer/TXWI must already be published,
     * but DONE must still be clear.
     */
    assert(stage == 0);
    assert(target->addr == expected_addr);
    assert(memcmp(target->txwi, txwi, expected_txwi_len) == 0);
    assert(!(target->ctrl & BIT(0)));
    stage = 1;
}

static void mock_publish(u32 ctrl)
{
    assert(stage == 1 && ctrl == expected_ctrl);
    stage = 2;
}

static void mock_wmb(void)
{
    assert(stage == 2 && target->ctrl == expected_ctrl);
    stage = 3;
}

#define dma_wmb() mock_dma_wmb()
#define WRITE_ONCE(v, val) (mock_publish(val), (v) = (val))
#define wmb() mock_wmb()
#define mt76_queue_is_emi(q) ((q)->emi)
#define cpu_to_le16(v) ((u16)(v))
#define Q_WRITE(q, field, value) ((void)(dev), (q)->field = (value))
"""
        + "\n" + add_buf + "\n" + kick
        + r"""

int main(void)
{
    unsigned int txwi_sizes[] = { 32, NPU_TXWI_LEN, sizeof(txwi) };
    unsigned int payload_sizes[] = { 64, 1500, 4096, 8191 };
    unsigned int tested = 0;
    for (unsigned int i = 0; i < sizeof(txwi); i++)
        txwi[i] = (u8)(i ^ 0x5a);
    for (unsigned int h = 0; h < RING_N; h++)
        for (unsigned int t = 0; t < sizeof(txwi_sizes) / sizeof(txwi_sizes[0]); t++)
            for (unsigned int p = 0; p < sizeof(payload_sizes) / sizeof(payload_sizes[0]); p++)
                for (unsigned int emi = 0; emi <= 1; emi++) {
                    struct mt76_driver_ops drv = { txwi_sizes[t] };
                    struct mt76_dev dev = { &drv };
                    struct mt76_phy phy = { &dev };
                    struct sk_buff skb = { payload_sizes[p] };
                    struct mt76_queue_buf buf = { 0x87654321 };
                    u16 emi_idx = 0xffff;
                    struct mt76_queue q = {
                        .desc = ring, .head = h, .ndesc = RING_N,
                        .entry = entry, .emi_cpu_idx = &emi_idx,
                        .emi = emi, .cpu_idx = 0xffff
                    };
                    memset(ring, 0, sizeof(ring));
                    memset(entry, 0, sizeof(entry));
                    target = &ring[h];
                    entry[h].skb = &skb;
                    entry[h].txwi = txwi;
                    expected_addr = buf.addr;
                    expected_txwi_len = txwi_sizes[t] > NPU_TXWI_LEN ?
                                        NPU_TXWI_LEN : txwi_sizes[t];
                    /* Literal device ABI rather than reusing driver masks. */
                    expected_ctrl = (skb.len << 18) |
                                    (expected_txwi_len << 1) | BIT(0);
                    stage = 0;
                    assert(mt76_npu_dma_add_buf(&phy, &q, &skb, &buf, txwi) == (int)h);
                    assert(stage == 2 && target->ctrl == expected_ctrl);
                    assert(q.head == (int)((h + 1) % RING_N) && q.queued == 1);
                    assert(entry[h].skip_buf0 && entry[h].skip_buf1);
                    assert(entry[h].skb == NULL && entry[h].txwi == NULL);
                    assert(entry[h].wcid == 0xffff);
                    mt76_dma_kick_queue(&dev, &q);
                    assert(stage == 3);
                    assert(emi ? emi_idx == q.head : q.cpu_idx == (unsigned int)q.head);
                    tested++;
                }
    printf("TX: %u descriptor-publication/kick cases passed\n", tested);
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
        cc + ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-sign-compare",
              str(c_file), "-o", str(exe)], check=True,
    )
    subprocess.run([str(exe)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mt76", type=Path, help="fully patched mt76 source tree")
    args = parser.parse_args()
    header = (args.mt76 / "airoha_offload.h").read_text()
    npu = (args.mt76 / "npu.c").read_text()
    dma = (args.mt76 / "dma.c").read_text()
    with tempfile.TemporaryDirectory(prefix="mt76-npu-desc-test-") as path:
        run_fixture("rx", rx_harness(header, npu), Path(path))
        run_fixture("tx", tx_harness(header, npu, dma), Path(path))


if __name__ == "__main__":
    main()
