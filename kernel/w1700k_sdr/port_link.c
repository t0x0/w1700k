// SPDX-License-Identifier: MIT
/*
 * w1700k-port-link: one of the unit's serial ports, joined to standard input and output.
 *
 *   w1700k-port-link --port DEV [--baud N]
 *
 * Every byte read from standard input goes to the port and every byte from the port to
 * standard output, as they come and unchanged, until standard input ends. Run over ssh it is
 * the port on the host. Nothing here speaks to what is on the port or knows its protocol.
 *
 * Two ports are handed over this way, each by its owner's command, which checks that there is
 * somebody to talk to and names the port and its speed (platform/README.md):
 *
 *   w1700k-efr32 link   the low-power radio (a Silicon Labs EFR32MG21) on the SoC's second
 *                       UART, /dev/ttyS1; its factory firmware talks at 115200 baud
 *   w1700k-gps link     the GPS receiver (an Airoha AG3352) on the high-speed UART,
 *                       /dev/ttyS2, which sends at 921600 baud
 *
 * Both are 8N1 with no flow control. The speed asked for is the speed on the wire: that takes
 * our kernel patch 0015, without which the second UART ran at half of 230400 and a quarter of
 * 115200, and the high-speed one at twice what was asked. 115200 is the default.
 *
 * Each port is there only where its owner keeps the thing on it switched on: the loader
 * enables it in the device tree at such a boot, and not otherwise.
 *
 * A port has one reader at a time: two would each get some of its bytes and neither a whole
 * sentence. Whoever reads one holds a lock on it (flock), this program included, and a second
 * is told so instead of being let in. The other reader there is on a unit is the 802.11
 * sniffer, which reads the GPS receiver when it is left to (SNIFFER_GPS in
 * /etc/w1700k/sniffer.conf).
 */
#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <linux/serial.h>

static int connect_raw_unix(const char *path)
{
	struct sockaddr_un su;

	if (!path || !*path || strlen(path) >= sizeof(su.sun_path))
		return -1;
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (s < 0)
		return -1;
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	memcpy(su.sun_path, path, strlen(path) + 1);
	if (connect(s, (const struct sockaddr *)&su, sizeof(su)) < 0) {
		if (errno != EINPROGRESS && errno != EAGAIN) {
			close(s);
			return -1;
		}
		struct pollfd p = { .fd = s, .events = POLLOUT };
		int err = 0;
		socklen_t elen = sizeof(err);
		int pr;

		do {
			pr = poll(&p, 1, 200);
		} while (pr < 0 && errno == EINTR);
		if (pr <= 0 || getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
			close(s);
			return -1;
		}
	}
	return s;
}

static int usage(void)
{
	fprintf(stderr, "usage: w1700k-port-link --port DEV [--baud 115200|230400|460800|921600]\n");
	return 2;
}

static speed_t speed_for(long baud)
{
	switch (baud) {
	case 115200: return B115200;
	case 230400: return B230400;
	case 460800: return B460800;
	case 921600: return B921600;
	default: return B0;
	}
}

/* All of `n` bytes to `fd`, waiting where it is not ready: 0, or -1 with errno. */
static int put(int fd, const unsigned char *bytes, ssize_t n)
{
	while (n > 0) {
		ssize_t done = write(fd, bytes, (size_t)n);

		if (done < 0) {
			struct pollfd wait = { .fd = fd, .events = POLLOUT };

			if (errno == EINTR)
				continue;
			if (errno != EAGAIN)
				return -1;
			poll(&wait, 1, -1);
			continue;
		}
		bytes += done;
		n -= done;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *port = NULL;
	struct serial_struct serial;
	struct termios tio;
	unsigned char buffer[4096];
	long baud = 115200;
	speed_t speed;
	char *end;
	int fd, ends = 0, is_sock = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--port") && i + 1 < argc) {
			port = argv[++i];
		} else if (!strcmp(argv[i], "--baud") && i + 1 < argc) {
			errno = 0;
			baud = strtol(argv[++i], &end, 10);
			if (errno || *end || end == argv[i])
				return usage();
		} else {
			return usage();
		}
	}
	if (!port)
		return usage();
	speed = speed_for(baud);
	if (speed == B0) {
		fprintf(stderr, "w1700k-port-link: %ld baud is not a speed of these ports (115200, 230400, 460800, 921600)\n", baud);
		return 2;
	}
	fd = open(port, O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (fd < 0) {
		fprintf(stderr, "w1700k-port-link: %s: %s\n", port, strerror(errno));
		return 1;
	}
	if (flock(fd, LOCK_EX | LOCK_NB)) {
		int flock_err = errno;
		const char *unix_sock = getenv("W1700K_PORT_LINK_UNIX");

		if (flock_err == EWOULDBLOCK && unix_sock && *unix_sock) {
			int s = connect_raw_unix(unix_sock);

			if (s >= 0) {
				close(fd);
				fd = s;
				is_sock = 1;
			}
		}
		if (!is_sock) {
			if (flock_err == EWOULDBLOCK)
				fprintf(stderr, "w1700k-port-link: %s is being read by another program on the unit, and a port has "
					"one reader (the 802.11 sniffer reads the GPS receiver's unless SNIFFER_GPS=0 in "
					"/etc/w1700k/sniffer.conf)\n", port);
			else
				fprintf(stderr, "w1700k-port-link: %s: %s\n", port, strerror(flock_err));
			close(fd);
			return 1;
		}
	}
	/* A port the device tree leaves disabled still has its device file: it is of no type. */
	if (!is_sock && isatty(fd) && !ioctl(fd, TIOCGSERIAL, &serial) && serial.type == PORT_UNKNOWN) {
		fprintf(stderr, "w1700k-port-link: %s is not there: the device tree of this boot leaves the port "
			"disabled\n", port);
		close(fd);
		return 1;
	}
	if (!is_sock && isatty(fd)) {
		if (tcgetattr(fd, &tio) < 0) {
			fprintf(stderr, "w1700k-port-link: %s: %s\n", port, strerror(errno));
			return 1;
		}
		cfmakeraw(&tio);
		tio.c_cflag &= ~(tcflag_t)(CSTOPB | CRTSCTS | PARENB);
		tio.c_cflag |= CLOCAL | CREAD;
		tio.c_cc[VMIN] = 1;
		tio.c_cc[VTIME] = 0;
		cfsetispeed(&tio, speed);
		cfsetospeed(&tio, speed);
		if (tcsetattr(fd, TCSANOW, &tio) < 0) {
			fprintf(stderr, "w1700k-port-link: %s cannot be set to %ld baud: %s\n", port, baud, strerror(errno));
			return 1;
		}
		tcflush(fd, TCIOFLUSH);
	}
	signal(SIGPIPE, SIG_IGN);
	for (;;) {
		struct pollfd fds[2] = { { .fd = ends ? -1 : STDIN_FILENO, .events = POLLIN }, { .fd = fd, .events = POLLIN } };
		ssize_t n;

		if (poll(fds, 2, ends ? 200 : -1) < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "w1700k-port-link: %s\n", strerror(errno));
			return 1;
		}
		if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
			n = read(fd, buffer, sizeof(buffer));
			if (n > 0) {
				if (put(STDOUT_FILENO, buffer, n) < 0)
					return 0;		/* nobody reads any more */
			} else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
				if (n == 0 && ends)
					return 0;
				fprintf(stderr, "w1700k-port-link: %s: %s\n", port, n ? strerror(errno) : "closed");
				return 1;
			}
		}
		if (ends && !(fds[1].revents & (POLLIN | POLLERR | POLLHUP)))	/* standard input ended and the port has said its last */
			return 0;
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			n = read(STDIN_FILENO, buffer, sizeof(buffer));
			if (n > 0) {
				if (put(fd, buffer, n) < 0) {
					fprintf(stderr, "w1700k-port-link: %s: %s\n", port, strerror(errno));
					return 1;
				}
			} else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
				ends = 1;
			}
		}
	}
}
