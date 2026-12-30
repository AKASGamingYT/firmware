#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rtl837x_common.h"
#include "rtl837x_lldp.h"
#include "rtl837x_port.h"
#include "rtl837x_regs.h"
#include "rtl837x_sfr.h"
#include "rtl837x_trap.h"
#include "machine.h"
#include "uip.h"
#include "timer.h"

/* ---------- platform mocks ---------- */

uint8_t uip_buf[UIP_CONF_BUFFER_ALLOC_SIZE];
uint16_t uip_len;
struct uip_eth_addr uip_ethaddr = { .addr = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55} };
uip_ipaddr_t uip_hostaddr;
char hostname[24] = "test";
const struct machine machine = {
	.machine_name = "TEST",
	.isRTL8373 = 1,
	.log_to_phys_port = { 1, 2, 3, 4, 5, 6, 7, 8, 9 },
};
char port_names[9][PORT_NAME_SIZE];
bool lldp_enabled;
uint8_t sfr_data[4];
volatile uint16_t SFR_DATA_U16;
volatile uint32_t ticks;

static uint16_t hw_links;

static char out_buf[4096];
static size_t out_len;

void write_char(char c)
{
	if (out_len < sizeof(out_buf) - 1)
		out_buf[out_len++] = c;
}

static void out_reset(void)
{
	out_len = 0;
	out_buf[0] = 0;
}

void print_string(const char *s) { while (*s) write_char(*s++); }
void print_byte(uint8_t v) { write_char("0123456789abcdef"[v >> 4]); write_char("0123456789abcdef"[v & 0xf]); }
void print_short(uint16_t v) { print_byte(v >> 8); print_byte(v); }
void itoa_short(uint16_t v)
{
	char b[6];
	int n = 0;
	do { b[n++] = (char)('0' + v % 10); v /= 10; } while (v);
	while (n) write_char(b[--n]);
}
void print_phys_port(uint8_t port) { itoa_short(machine.log_to_phys_port[port]); }

void reg_read_m(uint16_t reg)
{
	memset(sfr_data, 0, sizeof(sfr_data));
	if (reg == RTL837X_REG_LINKS_STS) {
		sfr_data[1] = (uint8_t)(hw_links & 0xff);
		sfr_data[2] = (uint8_t)(hw_links >> 8);
	}
}
void phy_read(uint8_t phy_id, uint8_t dev_id, uint16_t reg)
{
	(void)phy_id; (void)dev_id; (void)reg;
	memset(sfr_data, 0, sizeof(sfr_data));
}
enum sds_type port_to_sds_usage(uint8_t log_port) { (void)log_port; return SDS_EPHY; }
uint16_t port_pvid_get(uint8_t port) { (void)port; return 1; }
uint8_t port_lag_of(uint8_t port) { (void)port; return PORT_LAG_NONE; }
void tcpip_output(void) { uip_len = 0; }
void memcpyc(uint8_t *dst, const uint8_t *src, uint16_t len)
{
	while (len--)
		*dst++ = *src++;
}
uint16_t strlen_x(const char *s) { return (uint16_t)strlen(s); }

/* ---------- frame builder ---------- */

struct lldp_frame_hdr {
	uint8_t dst[MAC_ADDR_LEN];
	uint8_t src[MAC_ADDR_LEN];
	struct rtl_tag rtl_tag;
	uint8_t ethertype[2];
};
_Static_assert(sizeof(struct lldp_frame_hdr) == TRAP_RX_HDR_SIZE + 2, "trapped LLDP header layout");

static const uint8_t PEER[MAC_ADDR_LEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x29 };
static uint16_t frame_len;
static uint8_t frame_vlan;

static void start_frame(uint8_t port, uint16_t ethertype)
{
	struct lldp_frame_hdr h;
	memset(uip_buf, 0, 128);
	memset(&h, 0, sizeof(h));
	h.dst[0] = 0x01; h.dst[1] = 0x80; h.dst[2] = 0xc2; h.dst[5] = 0x0e;
	memcpy(h.src, PEER, MAC_ADDR_LEN);
	h.rtl_tag.tag = HTONS(RTL_FRAME_TAG_ID);
	h.rtl_tag.version = RTL_FRAME_TAG_VERSION;
	h.rtl_tag.pmask = HTONS(port);
	memcpy(uip_buf, &h, sizeof(h));
	frame_len = TRAP_RX_HDR_SIZE;
	if (frame_vlan) {
		/* 802.1Q tag after the RTL tag; TRAP_RX_BODY() steps over it. */
		uip_buf[frame_len++] = 0x81;
		uip_buf[frame_len++] = 0x00;
		uip_buf[frame_len++] = 0x00;
		uip_buf[frame_len++] = 0x0a;
	}
	uip_buf[frame_len++] = (uint8_t)(ethertype >> 8);
	uip_buf[frame_len++] = (uint8_t)(ethertype & 0xff);
}

static void put_tlv(uint8_t type, const uint8_t *body, uint16_t len)
{
	uip_buf[frame_len++] = (uint8_t)((type << 1) | ((len >> 8) & 1));
	uip_buf[frame_len++] = (uint8_t)(len & 0xff);
	if (len) {
		memcpy(&uip_buf[frame_len], body, len);
		frame_len += len;
	}
}

static void put_text_tlv(uint8_t type, const char *text)
{
	put_tlv(type, (const uint8_t *)text, (uint16_t)strlen(text));
}

static void put_mandatory(uint8_t chassis_subtype, const uint8_t *chassis, uint8_t chassis_len,
                          const char *port_id, uint16_t ttl)
{
	uint8_t ch[1 + 32];
	uint8_t pi[1 + 32];
	uint8_t t[2];

	ch[0] = chassis_subtype;
	memcpy(ch + 1, chassis, chassis_len);
	put_tlv(1, ch, (uint16_t)(1 + chassis_len));

	pi[0] = 5;
	memcpy(pi + 1, port_id, strlen(port_id));
	put_tlv(2, pi, (uint16_t)(1 + strlen(port_id)));

	t[0] = (uint8_t)(ttl >> 8);
	t[1] = (uint8_t)(ttl & 0xff);
	put_tlv(3, t, 2);
}

static void deliver(uint8_t port)
{
	uip_len = frame_len;
	(void)port;
	lldp_in();
}

static void reset_lldp(void)
{
	memset(lldp_neighbors, 0, sizeof(lldp_neighbors));
	memset(uip_buf, 0, sizeof(uip_buf));
	uip_len = 0;
	ticks = 0;
	hw_links = 0x3ff;
	lldp_enabled = true;
	frame_vlan = 0;
	lldp_init();
}

static void full_frame(uint8_t port, uint16_t ttl)
{
	static const uint8_t caps[4] = { 0x00, 0x04, 0x00, 0x04 };
	static const uint8_t mgmt[12] = { 4, 1, 192, 0, 2, 114, 1, 0, 0, 0, 0, 0 };

	start_frame(port, 0x88cc);
	put_mandatory(4, PEER, 6, "Port 46", ttl);
	put_text_tlv(4, "Gi0/46");
	put_text_tlv(5, "Catalyst-1");
	put_text_tlv(6, "Test switch");
	put_tlv(7, caps, 4);
	put_tlv(8, mgmt, 12);
	put_tlv(0, NULL, 0);
	deliver(port);
}

static void print_ttl_tlv(uint16_t ttl)
{
	uint8_t t[2] = { (uint8_t)(ttl >> 8), (uint8_t)(ttl & 0xff) };
	put_tlv(3, t, 2);
}

static void send_bad_length(uint8_t port)
{
	start_frame(port, 0x88cc);
	uint8_t ch[7] = { 4, 0x02, 0, 0, 0, 0, 0x29 };
	put_tlv(1, ch, 7);
	uint8_t pi[8] = { 5, 'P', 'o', 'r', 't', ' ', '4', '6' };
	put_tlv(2, pi, 8);
	/* Header says 10 bytes of TTL data, only one byte follows. */
	uip_buf[frame_len++] = (uint8_t)((3 << 1) | 0);
	uip_buf[frame_len++] = 10;
	uip_buf[frame_len++] = 0;
	deliver(port);
}

/* ---------- tests ---------- */

static int failures;
#define CHECK(cond, name) do { \
	if (cond) printf("PASS  %s\n", name); \
	else { printf("FAIL  %s (line %d)\n", name, __LINE__); failures++; } \
} while (0)

static void test_full(void)
{
	reset_lldp();
	full_frame(3, 120);
	const struct lldp_neighbor *n = &lldp_neighbors[3];
	CHECK(n->valid, "a valid LLDPDU is stored on its ingress port");
	CHECK(n->chassis_id_subtype == 4 && n->chassis_id_len == 6
	      && memcmp(n->chassis_id, PEER, 6) == 0, "chassis ID (MAC subtype)");
	CHECK(n->port_id_subtype == 5 && n->port_id_len == 7
	      && memcmp(n->port_id, "Port 46", 7) == 0, "port ID");
	CHECK(n->ttl == 120 && n->expires == 120, "TTL and remaining lifetime");
	CHECK(n->portdesc_len == 6 && memcmp(n->portdesc, "Gi0/46", 6) == 0, "port description");
	CHECK(n->sysname_len == 10 && memcmp(n->sysname, "Catalyst-1", 10) == 0, "system name");
	CHECK(n->sysdesc_len == 11 && memcmp(n->sysdesc, "Test switch", 11) == 0, "system description");
	CHECK(n->cap_supported == 4 && n->cap_enabled == 4, "system capabilities");
	CHECK(n->has_mgmt_ip && n->mgmt_ip[0] == 192 && n->mgmt_ip[1] == 0 && n->mgmt_ip[2] == 2
	      && n->mgmt_ip[3] == 114, "management IPv4 address");
	CHECK(!lldp_neighbors[2].valid && !lldp_neighbors[4].valid, "only the ingress port changes");
	CHECK(uip_len == 0, "uip_len is consumed");
}

static void test_malformed(void)
{
	reset_lldp();
	full_frame(3, 120);
	/* bad ethertype */
	start_frame(3, 0x0800);
	put_mandatory(4, PEER, 6, "X", 120);
	put_tlv(0, NULL, 0);
	deliver(3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 120, "wrong ethertype is ignored");
	/* truncated TLV */
	send_bad_length(3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 120, "TLV past the frame is rejected");
	/* missing End of LLDPDU */
	start_frame(3, 0x88cc);
	put_mandatory(4, PEER, 6, "Y", 60);
	deliver(3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 120, "frame without End TLV is rejected");
	/* missing TTL */
	start_frame(3, 0x88cc);
	uint8_t ch[7] = { 4, 0x02, 0, 0, 0, 0, 0x29 };
	uint8_t pi[8] = { 5, 'P', 'o', 'r', 't', ' ', '4', '6' };
	put_tlv(1, ch, 7);
	put_tlv(2, pi, 8);
	put_tlv(0, NULL, 0);
	deliver(3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 120, "mandatory TLVs are required");
	/* port out of range */
	start_frame(15, 0x88cc);
	put_mandatory(4, PEER, 6, "Z", 60);
	put_tlv(0, NULL, 0);
	deliver(15);
	CHECK(lldp_neighbors[3].valid, "an invalid ingress port is ignored");
	/* TTL 0 withdraws the neighbour */
	start_frame(3, 0x88cc);
	put_mandatory(4, PEER, 6, "Port 46", 0);
	put_tlv(0, NULL, 0);
	deliver(3);
	CHECK(!lldp_neighbors[3].valid, "TTL 0 removes the neighbour");
	CHECK(uip_len == 0, "uip_len is consumed on bad frames too");
}

static void test_vlan_and_empty_ids(void)
{
	reset_lldp();
	frame_vlan = 1;
	full_frame(3, 90);
	frame_vlan = 0;
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 90,
	      "a VLAN-tagged LLDPDU is accepted after the tag");

	/* Chassis TLV carrying only the subtype byte: no ID value, invalid. */
	start_frame(3, 0x88cc);
	uint8_t ch_empty[1] = { 4 };
	put_tlv(1, ch_empty, 1);
	uint8_t pi[8] = { 5, 'P', 'o', 'r', 't', ' ', '4', '6' };
	put_tlv(2, pi, 8);
	print_ttl_tlv(60);
	put_tlv(0, NULL, 0);
	deliver(3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].ttl == 90,
	      "a chassis ID without an ID value is rejected");

	/* Clearing is immediate for the CLI 'lldp off' path. */
	lldp_clear_neighbors();
	CHECK(!lldp_neighbors[3].valid, "lldp_clear_neighbors empties the table");
}

static void test_text_chassis_mac(void)
{
	/* UniFi APs/gateways send the chassis ID as subtype 7 text "xx:xx:xx:xx:xx:xx"
	 * (17 bytes); it must survive whole rather than being capped to 16. */
	static const char text_mac[] = "28:70:4e:59:65:f5";
	reset_lldp();
	start_frame(3, 0x88cc);
	put_mandatory(7, (const uint8_t *)text_mac, 17, "eth0", 120);
	put_tlv(0, NULL, 0);
	deliver(3);
	const struct lldp_neighbor *n = &lldp_neighbors[3];
	CHECK(n->valid && n->chassis_id_subtype == 7, "text-MAC chassis ID is accepted");
	CHECK(n->chassis_id_len == 17 && memcmp(n->chassis_id, text_mac, 17) == 0,
	      "a 17-byte text MAC chassis ID is stored whole");
	out_reset();
	lldp_show();
	CHECK(strstr(out_buf, "chassis 28:70:4e:59:65:f5,") != NULL, "lldp show prints the whole text MAC");
}

static void test_truncation(void)
{
	uint8_t big[300];
	uint8_t ch[1 + 60];
	uint8_t pi[1 + 100];

	reset_lldp();
	memset(big, 'S', sizeof(big));
	for (size_t i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)('a' + i % 26);
	start_frame(3, 0x88cc);
	ch[0] = 7;
	memset(ch + 1, 'C', 60);
	put_tlv(1, ch, 61);
	pi[0] = 5;
	memset(pi + 1, 'P', 100);
	put_tlv(2, pi, 101);
	print_ttl_tlv(60);
	put_tlv(4, big, 100);
	put_tlv(5, big, 100);
	put_tlv(6, big, 200);
	put_tlv(0, NULL, 0);
	deliver(3);
	const struct lldp_neighbor *n = &lldp_neighbors[3];
	CHECK(n->valid, "long but valid TLVs are accepted");
	CHECK(n->chassis_id_len == LLDP_CHASSIS_ID_MAX, "chassis ID is truncated to its field");
	CHECK(n->port_id_len == LLDP_PORT_ID_MAX, "port ID is truncated to its field");
	CHECK(n->portdesc_len == LLDP_PORTDESC_MAX, "port description is truncated to its field");
	CHECK(n->sysname_len == LLDP_SYSNAME_MAX, "system name is truncated to its field");
	CHECK(n->sysdesc_len == LLDP_SYSDESC_MAX, "system description is truncated to its field");
	CHECK(memcmp(n->sysname, big, LLDP_SYSNAME_MAX) == 0, "truncation keeps the first bytes");
}

static void step_second(void)
{
	ticks += SYS_TICK_HZ;
	lldp_tick();
}

static void test_aging_and_links(void)
{
	reset_lldp();
	hw_links = 0x3ff;
	full_frame(3, 3);
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].expires == 3, "lifetime starts at TTL");
	lldp_tick();
	CHECK(lldp_neighbors[3].expires == 3, "nothing expires before the timer's second");
	step_second();
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].expires == 2, "first second: TTL 3 -> 2");
	step_second();
	CHECK(lldp_neighbors[3].valid && lldp_neighbors[3].expires == 1, "second second: TTL 2 -> 1");
	step_second();
	CHECK(!lldp_neighbors[3].valid, "third second: neighbour expires");

	full_frame(3, 30);
	hw_links = (uint16_t)~((uint16_t)1 << 3);
	step_second();
	CHECK(!lldp_neighbors[3].valid, "link down removes the neighbour");

	full_frame(3, 30);
	lldp_enabled = false;
	step_second();
	CHECK(!lldp_neighbors[3].valid, "LLDP off clears the neighbours");

	lldp_enabled = true;
	full_frame(3, 30);
	CHECK(lldp_neighbors[3].valid, "entry can be learned again");
}

static void test_show(void)
{
	reset_lldp();
	out_reset();
	lldp_show();
	CHECK(strstr(out_buf, "No LLDP neighbours") != NULL, "empty table is reported");

	full_frame(3, 118);
	out_reset();
	lldp_show();
	CHECK(strstr(out_buf, "Port 4: Catalyst-1 (chassis 02:00:00:00:00:29, port Port 46, ttl 118, mgmt 192.0.2.114)") != NULL,
	      "lldp show prints physical port, identity, TTL and management address");
}

int main(void)
{
	reset_lldp();
	test_full();
	test_malformed();
	test_vlan_and_empty_ids();
	test_text_chassis_mac();
	test_truncation();
	test_aging_and_links();
	test_show();
	printf("\n%s (%d failure%s)\n", failures ? "LLDP: FAILURES" : "LLDP: ALL PASS",
	       failures, failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
