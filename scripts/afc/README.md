# Try the AFC userspace proof of concept

From the repository root, on a developer machine with Python 3.10 or later:

```sh
python3 scripts/afc/afc_poc.py demo
python3 scripts/afc/afc_poc.py demo --case gap
python3 -B -m unittest discover -s scripts/afc
```

No OpenWrt build, GPS receiver, radio, Internet connection or third-party Python packages are needed. This is a developer-side advisory client, not a way to increase transmit power. The local mutual TLS test uses the OpenSSL command-line tool. The demo starts a one-shot static gpsd fixture on an ephemeral loopback TCP port. It exchanges ordinary gpsd VERSION/WATCH/DEVICES/TPV messages and collects three distinct complete fixes. The mock inquiry uses the observed coordinates, referenced height and error estimates. It is an example, not a provider request.

The successful example calculates channel 5 (5975 MHz, occupying 5965–5985 MHz). Its two fictional ranges allow −2 and −4 dBm/MHz respectively. The more restrictive value applies to the whole channel; integrating it over 20 MHz gives 9.01 dBm, clipped to the fictional device cap of **9 dBm**. The output says `may_transmit: false`. Try `--case no-fix`, `denied`, `expired` or `gap`: none returns a power value. A stale reply cannot be reused after a change of fix or receiver.

## Read a real local gpsd (optional)

The demo does not connect to port 2947. To observe an actual receiver, configure and explicitly enable the normal gpsd service on its host; the OpenWrt gpsd package is disabled by default. Keep its socket on loopback. On the host running gpsd, use the device path that gpsd reports:

```sh
python3 scripts/afc/afc_poc.py observe --device /dev/ttyACM0
```

This reader speaks the gpsd 3.26.1 JSON protocol (3.15) at `127.0.0.1:2947`. It prints status transitions, not coordinates. Without Linux CLOCK_BOOTTIME or an independently known UTC error bound it reports `clock-unverified`. If you have measured that bound, supply it in milliseconds using `--utc-error-ms N` (0–250); the total including clock sampling must stay within 250 ms. A stable observation is still **not** a trusted AFC location. The reader does not send an inquiry, write hostapd configuration or change the radio.

Height above ellipsoid and height above mean sea level are retained separately; neither is relative to the antenna's local ground. GPSD's error estimates are hints, not an attested uncertainty region. The [gpsd TPV protocol](https://gpsd.io/gpsd_json.html#_tpv) describes the fields.

## Build the optional OpenWrt components

Nothing is enabled by default. The Python example runs on the development host; it is **not** part of the firmware. In an already configured OpenWrt build tree with feeds installed and a W1700K profile selected:

1. Select an AP-capable hostapd/wpad variant with 802.11ax support.
2. Select **Build hostapd AFC client support** (`CONFIG_WPA_AFC_SUPPORT=y`). Select `CONFIG_PACKAGE_afcd=m` only if you want to build the separate helper; it needs libcurl and the CA bundle. Select `CONFIG_PACKAGE_gpsd=m` separately if you want the normal GPS service package.
3. Build the selected packages:

```sh
make defconfig
make -j1 V=s package/network/services/hostapd/compile
# Matching prepared target kernel and toolchain required:
make -j1 V=s package/kernel/mac80211/compile
make -j1 V=s package/kernel/mt76/compile
# Optional when gpsd is selected:
make -j1 V=s package/feeds/packages/gpsd/compile
```

This adds no service, provider URL, credentials or transmit setting. Without the AFC option, hostapd's AFC client is not compiled. The common JSON parser rejects malformed input more strictly even when AFC is off. On AN7581, MT7996 and cfg80211 also reject unsupported standard-power AP declarations; normal low-power indoor operation is unchanged. The driver guard is part of the AN7581 source; its matching mac80211 and mt76 packages do not depend on the hostapd AFC option. Do not mix kernel modules from a different target tree or ABI.

The optional native client and relay are separate from the Python dry run: the latter cannot configure either one. Hostapd reply validation is not RF enforcement. Live standard-power operation would need a permitted jurisdiction and device, qualified installation/location data, a real authorized provider, and verified enforcement of channel and power caps, grant expiry and revocation on the radio. None of those is established by this demo.

## Replay through gpsd 3.26.1

Run the replay with gpsd 3.26.1, [gpsfake](https://gpsd.io/gpsfake.html) and matching Python gps bindings on the development host. For an upstream SCons build, set `GPSD_BUILD` to its absolute build directory containing gpsfake and the Python bindings:

```sh
export GPSD_HOME="$GPSD_BUILD" PYTHONPATH="$GPSD_BUILD"
export PATH="$GPSD_BUILD:$PATH"
python3 -B scripts/afc/replay_gpsfake.py
```

Use the Python interpreter for which the bindings were built. The OpenWrt r4 feed disables Python and omits gpsfake, including from gpsd-clients.

The test writes a temporary static NMEA log, starts gpsfake on an ephemeral port and reads the real gpsd TCP watcher output from a pseudo-terminal. It then uses the actual reported fixture position as the inquiry location in the read-only controller and sends it to the same loopback mutual-TLS test endpoint used by the unit suite. The synthetic channel-5 response goes from 16 to 7 dBm EIRP and expires; `may_transmit` is false throughout. The only clock and provider credentials in this path are temporary test data. No provider outside loopback, radio or actual grant is used. The C API is 14.0 and the JSON protocol is 3.15.

## Read-only inquiry

`provider.Controller` runs outside hostapd. It defaults to no inquiry. An integrator must supply a live Observer, the current independent UTC bound in nanoseconds via a callback and a trusted qualifier. For the exact device and observed fix the qualifier must return None unless it independently verifies receiver identity, 95% horizontal and vertical uncertainty, antenna height above ground, installation, jurisdiction, certified device, radio limits and provider access. GPSD alone cannot supply that evidence. No qualifier or endpoint is shipped.

The returned Installation selects one authenticated HTTPS endpoint, its CA and client certificate, operator-declared wire version, ruleset and one contiguous unpunctured channel. The [provider](https://www.wi-fi.com/wi-fi-afc) specifies access. See [WINNF-TS-3007](https://winnforum.org/specifications/) for frequency and channel inquiries. Direct mutual TLS binds each response to the selected endpoint and HTTP status. The native afcd stream does not convey those to its caller.

Call `update()` on source/config changes and at `next_wake_ns` (absolute CLOCK_BOOTTIME). The earlier of observation expiry and 80% of remaining lifetime schedules the next check. Use only its current return value. Revoke on teardown. A failed renewal drops the old advisory. The controller requires a fresh nonce and checks the same receiver generation, exact position/height/error inputs and independently qualified installation before and after the exchange. New timestamps with identical inputs do not cause repeated inquiries or extend expiry. It subtracts UTC uncertainty and the round trip from expiry.

A positive advisory identifies wiphy, physical radio, channel geometry, session, generation and boot deadline. Each occupied tuple gives half-open kHz bounds and the lowest applicable PSD in hundredths of dBm/MHz across that span. EIRP is a separate ceiling in hundredths of dBm. Both limits apply. No driver transport or apply/revoke acknowledgement exists. `may_transmit` stays false.

AN7581 hostapd rejects SP and indoor SP before changing configuration, with or without AFC compiled. Non-SP manual inquiries fail. The optional helper requires HTTPS. Neither native component dumps AFC bodies to debug output.

## Standard-power support remains unavailable

The W1700K retail design has a US FCC standard-power equipment grant (FCC ID MXF-W1700K, 17 March 2025). The retail AFC implementation requests spectrum from a provider, translates the response into driver power tables with rate-specific limits/backoff, and uses host-side renewal and fallback. Related development firmware has low-level power read/write and queue controls. This is a useful architectural precedent, not proof that the OpenWrt mt76 driver can enforce the same limits; the retail grant does not establish compliance of modified software or authorize operation outside its approved conditions.

An implementation needs a tested contract between the provider client and radio. It must identify the physical radio, occupied channel geometry and grant generation; confirm the applied EIRP/PSD ceiling (including data, control and offloaded traffic); prevent use of expired, revoked or superseded limits; and handle channel changes, failed commands, process loss, resets and stale acknowledgements without continuing unauthorized transmission. A host-managed design is possible if its actual failure and expiry behavior is established. An autonomous firmware deadline is one possible design, not a prerequisite imposed here. A command acknowledgement or advertised transmit-power element alone does not demonstrate applied RF limits.

No such complete contract has been verified for the selected AN7581 OpenWrt driver/firmware. Its admission guard refuses unsupported 6 GHz SP AP declarations. The advisory code does not change RF settings, and ordinary low-power indoor operation remains unchanged. Real operation is subject to local rules, device authorization and a valid grant.

## Validation performed

The Python suite passed 32 tests; the real gpsfake loopback replay produced synthetic 16 and 7 dBm limits followed by expiry, with `driver_status=unsupported` and `may_transmit=false`. Matching hostapd release 7 package-only builds with AFC off and on (including the separate afcd helper) compiled and linked for the W1700K profile with a retained compatible toolchain. The full matching mac80211/mt76 target build, physical enforcement, actual provider inquiry and device tests are not qualified by those results.
