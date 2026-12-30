# LLDP

RTLPlayground both transmits LLDP on enabled ports and learns one neighbour per port from received LLDPDUs.

## How received frames reach the CPU

`lldp on` sets the reserved-multicast action for `01:80:C2:00:00:0E` (`RTL837X_RMA0E_CONF`) to *trap*. A trapped frame goes to the CPU port set in `EXT_CPU_CTRL` by `trap_init()`, with the RTL tag carrying the ingress port and no VLAN tag inserted. `handle_rx()` dispatches the addressed group: STP (`...:00`), LACP (`...:02`) and LLDP (`...:0E` → `lldp_in()`). With LLDP off the action goes back to *forward* and the switch passes LLDPDUs like an unmanaged switch.

## Neighbour table

`lldp_in()` validates the Ethernet type `0x88cc` and parses the LLDPDU from `TRAP_RX_BODY() + 2` with strict bounds checks. Mandatory TLVs (Chassis ID, Port ID, TTL) and an End-of-LLDPDU TLV are required; a malformed frame leaves the previous entry untouched. A TTL of 0 clears the port's entry. Optional TLVs stored:

| TLV | Field |
|---|---|
| 1 Chassis ID | `chassis_id`, subtype 4 is shown as MAC |
| 2 Port ID | `port_id`, subtype 3 is shown as MAC |
| 3 TTL | `ttl` (advertised) and `expires` (counted down per second) |
| 4 Port Description | `port_description` |
| 5 System Name | `system_name` |
| 6 System Description | `system_description` |
| 7 System Capabilities | `cap_supported`, `cap_enabled` |
| 8 Management Address | first IPv4 address as `mgmt_ip` |

One neighbour is kept per logical port (`LLDP_NEIGHBOR_PORTS`); the strings are truncated to the limits in `rtl837x_lldp.h` (chassis 32, port ID 32, system name 63, system description 127, port description 64 bytes). The chassis and port ID limits leave room for a 17-character MAC sent as text (subtype 7, as UniFi APs and gateways do). Each second `lldp_tick()` ages the entries; TTL expiry and link down clear them, and `lldp off` clears the table immediately.

## API, web UI and console

- `GET /lldp.json`: the existing `on` and `portStatus` fields plus `neighbors` (see `doc/api.md`). The list is written within `TCP_OUTBUF_SIZE` and stops cleanly if it fills up.
- Web UI **LLDP** tab: each port row shows the neighbour's system name, chassis ID, port ID, management IP and remaining TTL.
- Console: `lldp on|off`, `lldp show` prints the current neighbours with physical port numbers, TTL and management IP.

## Tests

`test/test_lldp.c` compiles `rtl837x_lldp.c` unmodified with host ASan/UBSan and covers complete, malformed, truncated and TTL-0 frames, expiry, link down, `lldp off` and `lldp show`. `test/test_page_json.c` checks the `/lldp.json` output, MAC formatting, JSON escaping and the buffer guard with all nine ports populated.
