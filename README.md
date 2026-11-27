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
$ ansible-galaxy collection install zinrai.credstore
```

or, in a `requirements.yml` installed with `ansible-galaxy collection install -r requirements.yml`:

```yaml
collections:
  - name: zinrai.credstore
```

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

## Where the value goes

The value itself exists in two places only: in the memory of `ansible-playbook` on the controller, from the socket's answer until it is encrypted, and in the memory of the module on the host, running as root, from its decryption until `systemd-creds` has read it. It reaches `openssl` and `systemd-creds` through pipes: it is never an argument of a command, an environment variable or a file.

Between those two places it travels as follows:

1. The host makes a key pair with `openssl`. It answers with the certificate and with the private key sealed by `systemd-creds` with the host key; it writes nothing.
2. The controller encrypts the value to the certificate, with `openssl cms` and AES-256-GCM.
3. The host opens the sealed key, decrypts the value, and encrypts it into the credstore.

So the arguments and results of the module hold ciphertext, and the same goes for every place Ansible may put them: task output at any verbosity, `ANSIBLE_DEBUG` output, the log file, callbacks, temporary files on the controller and on the host with or without pipelining, the journal of the host, and the input that a host's sudo records with `log_input`. Opening it takes the host key of that host, `/var/lib/systemd/credential.secret`, which only its root can read and which already protects every credential in its credstore. A sealed key is also refused ten minutes after it was made.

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
