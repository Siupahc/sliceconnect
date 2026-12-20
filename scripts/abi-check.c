/*
 * Compile-time guard: SliceConnect loads libopenconnect-5.dll dynamically and
 * re-declares struct oc_ip_info and a few constants in internal/vpn/openconnect.go
 * instead of including openconnect.h. Building this file against the freshly built
 * openconnect.h fails if any of those assumptions no longer hold.
 */
#include <stddef.h>
#ifdef _WIN32
#include <winsock2.h> /* SOCKET, used by openconnect.h */
#endif
#include <openconnect.h>

_Static_assert(OPENCONNECT_API_VERSION_MAJOR == 5, "libopenconnect API major version changed");
_Static_assert(OC_CMD_CANCEL == 'x', "OC_CMD_CANCEL changed");
_Static_assert(PRG_ERR == 0 && PRG_INFO == 1, "progress levels changed");

/* Must match the struct oc_ip_info copy in internal/vpn/openconnect.go. */
struct sliceconnect_oc_ip_info {
	const char *addr;
	const char *netmask;
	const char *addr6;
	const char *netmask6;
	const char *dns[3];
	const char *nbns[3];
	const char *domain;
	const char *proxy_pac;
	int mtu;
	void *split_dns;
	void *split_includes;
	void *split_excludes;
	char *gateway_addr;
};

#define SAME_FIELD(f) \
	_Static_assert(offsetof(struct oc_ip_info, f) == offsetof(struct sliceconnect_oc_ip_info, f), \
		       "struct oc_ip_info layout changed: " #f)

SAME_FIELD(addr);
SAME_FIELD(netmask);
SAME_FIELD(addr6);
SAME_FIELD(netmask6);
SAME_FIELD(dns);
SAME_FIELD(nbns);
SAME_FIELD(domain);
SAME_FIELD(proxy_pac);
SAME_FIELD(mtu);
SAME_FIELD(split_dns);
SAME_FIELD(split_includes);
SAME_FIELD(split_excludes);
SAME_FIELD(gateway_addr);
_Static_assert(sizeof(struct oc_ip_info) == sizeof(struct sliceconnect_oc_ip_info),
	       "struct oc_ip_info size changed");

/*
 * Function pointer types used with GetProcAddress in internal/vpn/openconnect.go. Assigning
 * the real declarations to them fails to compile (-Werror) if a signature drifts.
 * The callback parameters of openconnect_vpninfo_new use the header's own typedefs: our Go
 * side passes NULL for the auth/config callbacks, and the remaining ones are checked below.
 */
typedef int (*oc_validate_cert_vfn)(void *privdata, const char *reason);
typedef void (*oc_progress_vfn)(void *privdata, int level, const char *fmt, ...);
typedef int (*fn_init_ssl)(void);
typedef void (*fn_vpninfo_free)(struct openconnect_info *);
typedef void (*fn_set_loglevel)(struct openconnect_info *, int);
typedef int (*fn_set_protocol)(struct openconnect_info *, const char *);
typedef int (*fn_parse_url)(struct openconnect_info *, const char *);
typedef int (*fn_set_cookie)(struct openconnect_info *, const char *);
typedef int (*fn_disable_dtls)(struct openconnect_info *);
typedef int (*fn_setup_dtls)(struct openconnect_info *, int);
typedef SOCKET (*fn_setup_cmd_pipe)(struct openconnect_info *);
typedef int (*fn_make_cstp)(struct openconnect_info *);
typedef int (*fn_setup_tun)(struct openconnect_info *, const char *, const char *);
typedef int (*fn_get_ip_info)(struct openconnect_info *, const struct oc_ip_info **,
			      const struct oc_vpn_option **, const struct oc_vpn_option **);
typedef const char *(*fn_get_ifname)(struct openconnect_info *);
typedef int (*fn_mainloop)(struct openconnect_info *, int, int);

_Static_assert(__builtin_types_compatible_p(oc_validate_cert_vfn, openconnect_validate_peer_cert_vfn),
	       "validate_peer_cert callback signature changed");
_Static_assert(__builtin_types_compatible_p(oc_progress_vfn, openconnect_progress_vfn),
	       "progress callback signature changed");

static fn_init_ssl c_init_ssl = openconnect_init_ssl;
static fn_vpninfo_free c_vpninfo_free = openconnect_vpninfo_free;
static fn_set_loglevel c_set_loglevel = openconnect_set_loglevel;
static fn_set_protocol c_set_protocol = openconnect_set_protocol;
static fn_parse_url c_parse_url = openconnect_parse_url;
static fn_set_cookie c_set_cookie = openconnect_set_cookie;
static fn_disable_dtls c_disable_dtls = openconnect_disable_dtls;
static fn_setup_dtls c_setup_dtls = openconnect_setup_dtls;
static fn_setup_cmd_pipe c_setup_cmd_pipe = openconnect_setup_cmd_pipe;
static fn_make_cstp c_make_cstp = openconnect_make_cstp_connection;
static fn_setup_tun c_setup_tun = openconnect_setup_tun_device;
static fn_get_ip_info c_get_ip_info = openconnect_get_ip_info;
static fn_get_ifname c_get_ifname = openconnect_get_ifname;
static fn_mainloop c_mainloop = openconnect_mainloop;

static struct openconnect_info *(*c_vpninfo_new)(const char *, openconnect_validate_peer_cert_vfn,
						 openconnect_write_new_config_vfn,
						 openconnect_process_auth_form_vfn,
						 openconnect_progress_vfn, void *) = openconnect_vpninfo_new;

int main(void)
{
	/* Reference everything so -Wunused-variable stays quiet under -Werror. */
	return !(c_init_ssl && c_vpninfo_free && c_set_loglevel && c_set_protocol && c_parse_url &&
		 c_set_cookie && c_disable_dtls && c_setup_dtls && c_setup_cmd_pipe && c_make_cstp &&
		 c_setup_tun && c_get_ip_info && c_get_ifname && c_mainloop && c_vpninfo_new);
}
