# zknock

Single packet authentication port knocking using zkcmp. A client proves it knows a password
with one UDP datagram. The server opens a pf table entry for the sender's
address, and the password never crosses the wire.


```sh
zkcmp -g knock.salt                          # once: random salt
zkcmp -s knock.salt -C knock.commit          # on the client: register
scp knock.commit server:/etc/zknock/         # the server keeps only this
```

Server (as root):

```sh
zknock -d -l 62201 -t 30 -x app.example -e 300 /etc/zknock/knock.commit
```

Client, when it needs access:

```sh
zknock -s knock.salt -t 30 -x app.example server.example 62201
```

## Usage

```text
zknock [-h hash] [-s salt] -t seconds [-x context] host port
zknock -d [-h hash] -t seconds [-x context] [-T table] [-e seconds] -l port commit
```

- `-d`: run as the daemon. It stays in the foreground, so run it under rc.d, systemd, or a similar supervisor.
- `-l`: UDP port the daemon listens on. Daemon only.
- `-t`: window in seconds.
- `-x`: context string. It binds a knock to one server.
- `-h`: hash, must match the one used for `zkcmp -C`.
- `-s`: salt file, client only.
- `-T`: pf table name, daemon only. Default `zknock`.
- `-e`: seconds an address stays open after a valid knock, daemon only. Default `300`.

## pf setup

```pf
table <zknock> persist
pass in quick on egress proto udp to port 62201 keep state
pass in quick on egress proto tcp from <zknock> to any port 22 keep state
block in quick on egress proto tcp to any port 22
```

## How it works

A knock is a zkcmp proof (`R`, `s`), 768 bytes, made by the client for the
commitment `Y`. The challenge covers `Y`, `R`, the window, and the context.
The server checks the proof for the current window, then the previous one.

A proof is fresh on every run, so two knocks never look the same. The first
accepted knock from an address adds it to pf. A later valid knock refreshes
its expiry.

## Building

Needs OpenSSL (`libcrypto`). On Linux it also needs `libbsd`.

```sh
make
make install
```
## License

See [LICENSE](LICENSE).

## Author

Nami Arjmandi