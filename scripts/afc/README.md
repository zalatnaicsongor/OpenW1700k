# Try the AFC userspace proof of concept

From the repository root, on a developer machine with Python 3.10 or later:

```sh
python3 scripts/afc/afc_poc.py demo
python3 scripts/afc/afc_poc.py demo --case gap
python3 -B -m unittest discover -s scripts/afc
```

No OpenWrt build, GPS receiver, radio, Internet connection or Python packages are needed. The demo starts a one-shot static gpsd fixture on an ephemeral loopback TCP port. It exchanges ordinary gpsd VERSION/WATCH/DEVICES/TPV messages and collects three distinct complete fixes. The mock inquiry uses the observed coordinates, referenced height and error estimates. It is an example, not a provider request.

The successful example calculates channel 5 (5975 MHz, occupying 5965–5985 MHz). Its two fictional ranges allow −2 and −4 dBm/MHz respectively. The more restrictive value applies to the whole channel; integrating it over 20 MHz gives 9.01 dBm, clipped to the fictional device cap of **9 dBm**. The output says `may_transmit: false`. Try `--case no-fix`, `denied`, `expired` or `gap`: none returns a power value. A stale reply cannot be reused after a change of fix or receiver.

## Read a real local gpsd (optional)

The demo does not connect to port 2947. To observe an actual receiver, configure and explicitly enable the normal gpsd service on its host; the OpenWrt gpsd package is disabled by default. Keep its socket on loopback. On the host running gpsd, use the device path that gpsd reports:

```sh
python3 scripts/afc/afc_poc.py observe --device /dev/ttyACM0
```

This reader speaks the gpsd 3.26.1 JSON protocol (14.0) at `127.0.0.1:2947`. It prints status transitions, not coordinates. Without an independently known UTC error bound it reports `clock-unverified`. If you have measured that bound, supply it in milliseconds using `--utc-error-ms N` (0–250); do not infer it from GPSD's fix. A stable observation is still **not** a trusted AFC location. The reader does not send an inquiry, write hostapd configuration or change the radio.

Height above ellipsoid and height above mean sea level are retained separately; neither is relative to the antenna's local ground. GPSD's error estimates are hints, not an attested uncertainty region. The [gpsd TPV protocol](https://gpsd.io/gpsd_json.html#_tpv) describes the fields.

## Build the optional OpenWrt components

Nothing is enabled by default. The Python example runs on the development host; it is **not** part of the firmware. In an already configured OpenWrt build tree with feeds installed and a W1700K profile selected:

1. Select an AP-capable hostapd/wpad variant with 802.11ax support.
2. Select **Build hostapd AFC client support** (`CONFIG_WPA_AFC_SUPPORT=y`). Select `CONFIG_PACKAGE_afcd=m` only if you want to build the separate helper; it needs libcurl and the CA bundle. Select `CONFIG_PACKAGE_gpsd=m` separately if you want the normal GPS service package.
3. Build the selected packages:

```sh
make defconfig
make -j1 V=s package/network/services/hostapd/compile
# Optional when gpsd is selected:
make -j1 V=s package/feeds/packages/gpsd/compile
```

This adds no service, provider URL, credentials, transmit setting or kernel change. Without the AFC option, hostapd's AFC client is not compiled. The common JSON parser does reject malformed input more strictly even when AFC is off. Normal low-power indoor operation is unchanged.

The optional native client and relay are separate from the Python dry run: the latter cannot configure either one. Hostapd reply validation is not RF enforcement. Live standard-power operation would need a permitted jurisdiction and device, qualified installation/location data, a real authorized provider, and verified enforcement of channel and power caps, grant expiry and revocation on the radio. None of those is established by this demo.
