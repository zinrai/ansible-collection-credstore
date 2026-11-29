# zinrai.credstore

An Ansible collection to deliver secret values into the systemd credstore, `/etc/credstore.encrypted`, of the hosts of a play with [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html).

## Overview

The collection has one module, `zinrai.credstore.credential`. On the controller, it fetches a secret by name from a Unix socket. On the host, it encrypts the value with the host key into `/etc/credstore.encrypted/<credential>`, only when the value differs from the one already there, so that the task reports a change, and notifies its handlers, only on a real change.

A playbook names secrets and never holds them: the value goes from the socket to the host without becoming a variable. On the way it is encrypted to a key that the host makes for that one delivery, so what Ansible carries, and whatever it logs or stores of that, opens on that host only, as root.

The socket speaks the socket contract of [zinrai/credstore-delivery](https://github.com/zinrai/credstore-delivery), and credentials are named and placed as credstore-delivery does, so either can deliver to a host. [zinrai/sakura-secrets-socket](https://github.com/zinrai/sakura-secrets-socket) serves the contract from SAKURA Cloud Secret Manager.

## Requirements

- Controller: ansible-core 2.19 or later, openssl 3.0 or later, and the socket, reachable by the user that runs `ansible-playbook`
- Hosts: systemd 250 or later, openssl 3.0 or later, Python, and `become` to root

A controller or a host without `openssl` fails the task with a message that names it.

## Installation

```bash
$ ansible-galaxy collection install git+https://github.com/zinrai/ansible-collection-credstore.git,v1.0.1
```

or, in a `requirements.yml` installed with `ansible-galaxy collection install -r requirements.yml`:

```yaml
collections:
  - name: https://github.com/zinrai/ansible-collection-credstore.git
    type: git
    version: v1.0.1
```

The collection is not published on Ansible Galaxy: it installs from this repository, at a release tag.

## Usage

Name the secrets in a task:

```yaml
- name: Deliver the credentials of web.service
  become: true
  zinrai.credstore.credential:
    name: "{{ item }}"
    socket: /run/user/1000/secrets.sock
  loop:
    - web/db-password
    - shared/api-token
  notify: Restart web
```

| Option | Description |
|--------|-------------|
| name   | The name of the secret, as the socket serves it: segments of letters, digits, `_` and `-`, joined by `/` |
| socket | The path of the Unix socket on the controller |

`ansible-doc zinrai.credstore.credential` shows the full documentation.

The credential on the host replaces `/` with `.`: `web/db-password` is delivered as `/etc/credstore.encrypted/web.db-password`. The task returns both, as `credential` and `path`.

To set the socket once for a play, use `module_defaults`. `~` and environment variables in the path are those of the controller:

```yaml
- hosts: web
  become: true
  module_defaults:
    zinrai.credstore.credential:
      socket: $XDG_RUNTIME_DIR/secrets.sock
  tasks:
    - name: Deliver the database password of web.service
      zinrai.credstore.credential:
        name: web/db-password
```

Run the playbook while the socket is served:

```bash
$ ansible-playbook web.yml
TASK [Deliver the credentials of web.service] *********************************
changed: [web1] => (item=web/db-password)
ok: [web1] => (item=shared/api-token)
```

`--check` fetches and compares, and writes nothing.

The socket is asked once for each host and name, not once for each name. Each delivery calls the host twice: once for a key, once with the value.

The host key `/var/lib/systemd/credential.secret` is created by `systemd-creds` on the first delivery. A credential that no longer decrypts is an error; remove the file by hand and deliver it again.

The module has no `state`: remove a credential that is no longer needed with `ansible.builtin.file` and `state: absent`.

## Example

[`example/`](./example) delivers two secrets to the machine it runs on and starts a service that loads them. It needs a machine with systemd 250 or later, openssl, ansible-core and `sudo`, and no secret store: `store.py` serves the two values from a dict in the script.

Three roles do the work: `demo` places the unit of the service, `demo_conf` names the credentials in a drop-in and delivers them, and `demo_enable` starts the service. `demo_conf` depends on `demo`, so the play names `demo_conf` and `demo_enable`. It sets the socket once, with `module_defaults`.

Install the collection, serve the secrets, and run the playbook; `-K` asks for the `sudo` password:

```bash
$ ansible-galaxy collection install git+https://github.com/zinrai/ansible-collection-credstore.git
$ cd example/ansible
$ python3 ../store.py &
$ ansible-playbook example.yml -K
```

The service logs the name and the size of each credential it was given:

```bash
$ journalctl -u demo.service -o cat
demo.api-token 13 bytes
demo.db-password 16 bytes
```

A second run changes nothing. After a value in `store.py` is changed and `store.py` is started again, the next run replaces that credential and restarts the service.

To remove what the playbook placed:

```bash
$ sudo systemctl stop demo.service
$ sudo rm -r /etc/systemd/system/demo.service /etc/systemd/system/demo.service.d
$ sudo rm /etc/credstore.encrypted/demo.db-password /etc/credstore.encrypted/demo.api-token
$ sudo systemctl daemon-reload
```

The host key `/var/lib/systemd/credential.secret` stays: other credentials of the machine may be encrypted with it.

## Where the value goes

The value itself exists in two places only: in the memory of `ansible-playbook` on the controller, from the socket's answer until it is encrypted, and in the memory of the module on the host, running as root, from its decryption until `systemd-creds` has read it. It reaches `openssl` and `systemd-creds` through pipes: it is never an argument of a command, an environment variable or a file.

Between those two places it travels as follows:

1. The host makes a key pair with `openssl`. It keeps the private key in `/run/zinrai.credstore`, a directory on tmpfs that only root can read, and answers with the certificate and the name of that file.
2. The controller encrypts the value to the certificate, with `openssl cms` and AES-256-GCM.
3. The host reads the private key and removes its file, decrypts the value, and encrypts it into the credstore.

So the arguments and results of the module hold ciphertext, and the same goes for every place Ansible may put them: task output at any verbosity, `ANSIBLE_DEBUG` output, the log file, callbacks, temporary files on the controller and on the host with or without pipelining, the journal of the host, and the input that a host's sudo records with `log_input`. Opening it takes the private key of that delivery, which exists only on the host and only between the two calls. A record of the arguments therefore opens nothing once the delivery is done, not even with the host key, `/var/lib/systemd/credential.secret`.

A run stopped between the two calls leaves the private key in `/run/zinrai.credstore` until the next boot. It opens only the value of that one delivery, and only for root, who can read the credstore anyway.

## Consuming a credential

A service takes a credential with a drop-in such as

```ini
[Service]
LoadCredentialEncrypted=web.db-password:/etc/credstore.encrypted/web.db-password
```

and reads it from `$CREDENTIALS_DIRECTORY/web.db-password`. It reads the credential when it starts, so a changed value reaches it on a restart: notify a handler that restarts the service, or leave `notify` out where the restart stays with the operator. Deliver the credentials before the task that starts the service.

## Versioning

Releases follow [semantic versioning](https://semver.org/). The interface is the module `zinrai.credstore.credential`: its options, its return values and the names and places of the credentials it writes. A file whose name begins with an underscore, such as `plugins/module_utils/_credstore.py`, is private to the collection and may change in any release.

[CHANGELOG.rst](./CHANGELOG.rst) lists the changes of each release.

## License

GNU General Public License v3.0 or later. See [LICENSE](./LICENSE).
