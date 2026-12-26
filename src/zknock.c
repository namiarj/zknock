#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <bsd/readpassphrase.h>
#include <bsd/string.h>
#include <sys/prctl.h>
#else
#include <readpassphrase.h>
#endif

#include "zkcmp.h"

#define PFCTL "/sbin/pfctl"
#define DEFAULT_EXPIRE	900
#define MAX_SEEN	4096
#define MAX_OPEN	1024
#define MAX_VERIFY	64

struct seen {
	unsigned char digest[DIGEST_LEN];
	time_t until;
};

struct opened {
	struct in_addr ip;
	time_t until;
};

static struct {
	char pw[PW_MAX];
	unsigned char salt[DIGEST_LEN], pre[DIGEST_LEN], digest[DIGEST_LEN];
	unsigned char commitment[COMMIT_LEN], proof[PROOF_LEN];
} sec;

static struct seen seen[MAX_SEEN];
static size_t nseen;
static struct opened opened[MAX_OPEN];
static size_t nopen;
static volatile sig_atomic_t stop;
static const char *table = "zknock";
static time_t expire = DEFAULT_EXPIRE;

_Noreturn static void
usage(void)
{
	fprintf(stderr,
	    "usage: zknock [-h hash] [-s salt] -t seconds [-x context] "
	    "host port\n"
	    "       zknock -d [-h hash] -t seconds [-x context] [-T table]\n"
	    "              [-e seconds] -l port commit\n");
	exit(ERR_EXIT);
}

static void
guard(int ok, const char *what)
{
	if (!ok)
		errx(ERR_EXIT, "%s failed", what);
}

static size_t
read_file(const char *path, void *buf, size_t cap)
{
	FILE *f = fopen(path, "rb");
	size_t n;
	int bad;

	if (f == NULL)
		err(ERR_EXIT, "failed to open %s", path);
	n = fread(buf, 1, cap, f);
	bad = ferror(f) || fgetc(f) != EOF;
	fclose(f);
	if (bad)
		errx(ERR_EXIT, "invalid file size or read error: %s", path);
	return n;
}

static void
load(const char *path, unsigned char *out, size_t len)
{
	unsigned char buf[B64_LEN(COMMIT_LEN) + 2];
	size_t n = read_file(path, buf, sizeof(buf));

	if (n == len) {
		memcpy(out, buf, len);
		return;
	}
	if (n == B64_LEN(len) + 1 && buf[n - 1] == '\n')
		n--;
	if (n != B64_LEN(len) ||
	    EVP_DecodeBlock(out, buf, (int)n) != (int)len)
		errx(ERR_EXIT, "invalid size or encoding: %s", path);
}

static uint64_t
number(const char *s)
{
	char *end;
	unsigned long long v;

	if (*s < '0' || *s > '9')
		usage();
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || *end || v == 0)
		usage();
	return v;
}

static void
init_group(struct zkcmp *z)
{
	z->ctx = BN_CTX_new();
	z->g = BN_new();
	z->p = BN_get_rfc3526_prime_3072(NULL);
	z->q = BN_dup(z->p);
	guard(z->ctx && z->g && z->p && z->q && BN_sub_word(z->q, 1) == 1 &&
	    BN_rshift1(z->q, z->q) == 1 && BN_set_word(z->g, 2) == 1,
	    "group setup");
}

static void
wipe(void)
{
	explicit_bzero(&sec, sizeof(sec));
}

static void
onsig(int sig)
{
	wipe();
	signal(sig, SIG_DFL);
	raise(sig);
}

static void
derive(const struct zkcmp *z)
{
	EVP_MD_CTX *h = EVP_MD_CTX_new();
	unsigned int len = 0;

	if (z->s && read_file(z->s, sec.salt, sizeof(sec.salt)) !=
	    sizeof(sec.salt))
		errx(ERR_EXIT, "invalid salt size: %s", z->s);
	guard(h && EVP_DigestInit_ex(h, z->h, NULL) == 1 &&
	    EVP_DigestUpdate(h, DOMAIN_SEPARATOR, sizeof(DOMAIN_SEPARATOR)) == 1,
	    "hashing");
	guard(readpassphrase("Password: ", sec.pw, sizeof(sec.pw),
	    RPP_ECHO_OFF | RPP_REQUIRE_TTY) && *sec.pw, "password input");
	guard(EVP_DigestUpdate(h, sec.pw, strlen(sec.pw)) == 1, "hashing");
	explicit_bzero(sec.pw, sizeof(sec.pw));
	guard(EVP_DigestFinal_ex(h, sec.pre, &len) == 1 && len == DIGEST_LEN,
	    "hashing");
	EVP_MD_CTX_free(h);
	guard(PKCS5_PBKDF2_HMAC((const char *)sec.pre, DIGEST_LEN, sec.salt,
	    z->s ? DIGEST_LEN : 0, PBKDF2_ITER, EVP_sha512(), DIGEST_LEN,
	    sec.digest), "key derivation");
	explicit_bzero(sec.pre, sizeof(sec.pre));
}

static void
knock(const char *host, const char *port, const unsigned char *buf,
    size_t len)
{
	struct addrinfo hints, *res, *ai;
	int error, fd, sent = 0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if ((error = getaddrinfo(host, port, &hints, &res)) != 0)
		errx(ERR_EXIT, "%s: %s", host, gai_strerror(error));
	for (ai = res; ai != NULL && !sent; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd == -1)
			continue;
		sent = sendto(fd, buf, len, 0, ai->ai_addr, ai->ai_addrlen) ==
		    (ssize_t)len;
		close(fd);
	}
	freeaddrinfo(res);
	if (!sent)
		errx(ERR_EXIT, "failed to send knock to %s", host);
}

static int
run_client(struct zkcmp *z, const char *host, const char *port)
{
	guard(mlock(&sec, sizeof(sec)) == 0, "mlock");
	guard(atexit(wipe) == 0, "atexit");
#ifdef __linux__
	guard(prctl(PR_SET_DUMPABLE, 0) == 0, "prctl");
#endif
	signal(SIGHUP, onsig);
	signal(SIGINT, onsig);
	signal(SIGQUIT, onsig);
	signal(SIGTERM, onsig);
#ifdef __OpenBSD__
	if (pledge("stdio rpath wpath tty dns inet", NULL) == -1)
		err(ERR_EXIT, "pledge");
#endif
	init_group(z);
	derive(z);
	guard(commit(z, sec.digest, sec.commitment) == 0,
	    "commitment generation");
	z->window = (uint64_t)time(NULL) / z->t + 1;
	guard(prove(z, sec.digest, sec.commitment, sec.proof) == 0,
	    "proof generation");
	knock(host, port, sec.proof, PROOF_LEN);
	return OK_EXIT;
}

static void
pf_table(const char *op, const char *addr)
{
	pid_t pid = fork();
	int status;

	if (pid == -1) {
		warn("fork");
		return;
	}
	if (pid == 0) {
		execl(PFCTL, "pfctl", "-q", "-t", table, "-T", op,
		    (char *)addr, (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
		;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		warnx("pfctl %s failed", op);
}

static void
pf_ip(const char *op, const struct in_addr *ip)
{
	char buf[INET_ADDRSTRLEN];

	if (inet_ntop(AF_INET, ip, buf, sizeof(buf)) == NULL)
		return;
	warnx("%s %s", op, buf);
	pf_table(op, buf);
}

static void
expire_entries(time_t now)
{
	size_t i = 0;

	while (i < nseen) {
		if (seen[i].until <= now)
			seen[i] = seen[--nseen];
		else
			i++;
	}
	i = 0;
	while (i < nopen) {
		if (opened[i].until <= now) {
			pf_ip("delete", &opened[i].ip);
			opened[i] = opened[--nopen];
		} else
			i++;
	}
}

static void
open_addr(const struct in_addr *ip, time_t now)
{
	size_t i;

	for (i = 0; i < nopen; i++)
		if (opened[i].ip.s_addr == ip->s_addr) {
			opened[i].until = now + expire;
			return;
		}
	if (nopen == MAX_OPEN) {
		warnx("open table full, dropping knock");
		return;
	}
	opened[nopen].ip = *ip;
	opened[nopen++].until = now + expire;
	pf_ip("add", ip);
}

static int
authentic(struct zkcmp *z, const unsigned char commitment[COMMIT_LEN],
    const unsigned char packet[PROOF_LEN], time_t now)
{
	z->window = (uint64_t)now / z->t + 1;
	if (verify(z, commitment, packet) == OK_EXIT)
		return 1;
	if (z->window > 1) {
		z->window--;
		return verify(z, commitment, packet) == OK_EXIT;
	}
	return 0;
}

static void
serve(struct zkcmp *z, int fd, const unsigned char commitment[COMMIT_LEN])
{
	unsigned char packet[PROOF_LEN + 1], digest[DIGEST_LEN];
	struct sockaddr_in from;
	struct pollfd pfd = { fd, POLLIN, 0 };
	socklen_t fromlen;
	ssize_t n;
	time_t now, second = 0;
	unsigned int verifies = 0, dlen = 0;
	size_t i;

	while (!stop) {
		if (poll(&pfd, 1, 1000) == -1) {
			if (errno == EINTR)
				continue;
			err(ERR_EXIT, "poll");
		}
		now = time(NULL);
		expire_entries(now);
		if (!(pfd.revents & POLLIN))
			continue;
		fromlen = sizeof(from);
		n = recvfrom(fd, packet, sizeof(packet), 0,
		    (struct sockaddr *)&from, &fromlen);
		if (n != PROOF_LEN)
			continue;
		if (EVP_Digest(packet, PROOF_LEN, digest, &dlen,
		    EVP_sha256(), NULL) != 1)
			continue;
		for (i = 0; i < nseen; i++)
			if (memcmp(seen[i].digest, digest, DIGEST_LEN) == 0)
				break;
		if (i < nseen)
			continue;
		if (now != second) {
			second = now;
			verifies = 0;
		}
		if (verifies >= MAX_VERIFY)
			continue;
		verifies++;
		if (!authentic(z, commitment, packet, now))
			continue;
		if (nseen == MAX_SEEN) {
			warnx("replay cache full, dropping knock");
			continue;
		}
		memcpy(seen[nseen].digest, digest, DIGEST_LEN);
		seen[nseen++].until = now + (time_t)(2 * z->t) + 1;
		open_addr(&from.sin_addr, now);
	}
}

static void
onstop(int sig)
{
	(void)sig;
	stop = 1;
}

static int
run_daemon(struct zkcmp *z, uint64_t port, const char *commit_path)
{
	struct sockaddr_in sin;
	unsigned char commitment[COMMIT_LEN];
	int fd;

	signal(SIGHUP, onstop);
	signal(SIGINT, onstop);
	signal(SIGQUIT, onstop);
	signal(SIGTERM, onstop);
	load(commit_path, commitment, COMMIT_LEN);
	init_group(z);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	guard(fd != -1, "socket");
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((in_port_t)port);
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	guard(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0, "bind");
#ifdef __OpenBSD__
	if (pledge("stdio inet proc exec",
	    "stdio rpath wpath inet route proc exec") == -1)
		err(ERR_EXIT, "pledge");
#endif
	pf_table("flush", NULL);
	serve(z, fd, commitment);
	pf_table("flush", NULL);
	close(fd);
	return OK_EXIT;
}

int
main(int argc, char **argv)
{
	struct zkcmp z = { 0 };
	struct rlimit rl = { 0, 0 };
	uint64_t port = 0;
	int ch, d = 0, e = 0, T = 0;

	guard(setrlimit(RLIMIT_CORE, &rl) == 0, "setrlimit");
	while ((ch = getopt(argc, argv, "de:h:l:s:t:T:x:")) != -1) {
		switch (ch) {
		case 'd':
			if (d)
				usage();
			d = 1;
			break;
		case 'e':
			if (e)
				usage();
			e = 1;
			expire = (time_t)number(optarg);
			break;
		case 'h':
			if (z.h)
				usage();
			if (!strcmp(optarg, "sha512-256"))
				z.h = EVP_sha512_256();
			else if (!strcmp(optarg, "sha3-256"))
				z.h = EVP_sha3_256();
			else if (!strcmp(optarg, "sha256"))
				z.h = EVP_sha256();
			else
				usage();
			break;
		case 'l':
			if (port)
				usage();
			port = number(optarg);
			if (port > 65535)
				usage();
			break;
		case 's':
			if (z.s)
				usage();
			z.s = optarg;
			break;
		case 't':
			if (z.t)
				usage();
			z.t = number(optarg);
			break;
		case 'T':
			if (T)
				usage();
			T = 1;
			table = optarg;
			break;
		case 'x':
			if (z.x)
				usage();
			z.x = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (!z.h)
		z.h = EVP_sha256();
	if (!z.t)
		usage();
	if (d) {
		if (z.s || !port || argc != 1)
			usage();
		return run_daemon(&z, port, argv[0]);
	}
	if (port || e || T || argc != 2)
		usage();
	return run_client(&z, argv[0], argv[1]);
}
