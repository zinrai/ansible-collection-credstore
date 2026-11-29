#!/usr/bin/python

# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
module: credential
short_description: Deliver a secret from a Unix socket into the systemd credstore
version_added: '1.0.0'
author:
  - Hiroshi Umehara (@zinrai)
description:
  - Fetches a secret by name from a Unix socket on the controller and stores it
    on the host as an encrypted credential in C(/etc/credstore.encrypted),
    where systemd units load it with C(LoadCredentialEncrypted=).
  - The credential is replaced only when its value differs from the secret, so
    the task reports a change, and notifies its handlers, only then.
  - The secret never becomes an Ansible variable. Between the controller and
    the host it is encrypted to a key that the host makes for that one
    delivery and removes when the delivery is done. Task output, logs and
    temporary files therefore hold only data that nothing opens afterwards.
options:
  name:
    description:
      - The name of the secret, as the socket serves it.
      - One or more segments of letters, digits, V(_) and V(-), joined by
        V(/).
      - The credential on the host is named after it, with every V(/) replaced
        by V(.). The secret V(web/db-password) becomes the credential
        C(web.db-password), in the file
        C(/etc/credstore.encrypted/web.db-password).
    type: str
    required: true
  socket:
    description:
      - The path of the Unix socket on the controller that serves the secrets.
      - It answers C(GET /<name>) over HTTP with status 200 and the value as
        the body, or with status 404 when it has no secret of that name.
      - To set it once for all tasks of a play, use C(module_defaults).
    type: path
    required: true
extends_documentation_fragment:
  - ansible.builtin.action_common_attributes
  - ansible.builtin.action_common_attributes.flow
attributes:
  action:
    support: full
  async:
    support: none
  bypass_host_loop:
    support: none
  check_mode:
    support: full
    details:
      - Fetches the secret and compares it with the credential on the host,
        and writes nothing to the credstore.
  diff_mode:
    support: none
    details:
      - The value of a secret is never shown.
  platform:
    support: full
    platforms: posix
    details:
      - The host must run systemd.
requirements:
  - openssl 3.0 or later on the controller and on the host
  - systemd 250 or later on the host
notes:
  - The task must run as root on the host, so set C(become). The key that
    encrypts credentials, C(/var/lib/systemd/credential.secret), is readable
    by root only.
  - The socket is asked once for each host.
  - Between the two steps of a delivery the host keeps the key of that
    delivery in C(/run/zinrai.credstore), readable by root only. A run
    stopped between them leaves the key there until the next boot.
  - A credential that no longer decrypts, as after the machine ID of the host
    changed, fails the task. Remove the file and deliver again.
seealso:
  - module: ansible.builtin.file
    description: Removes a credential that is no longer needed, with O(ansible.builtin.file#module:state=absent).
  - name: systemd-creds
    description: The tool that encrypts credentials on the host.
    link: https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html
  - name: Credentials in systemd
    description: How services load credentials.
    link: https://systemd.io/CREDENTIALS/
  - name: credstore-delivery
    description: Defines the contract of the socket.
    link: https://github.com/zinrai/credstore-delivery
"""

EXAMPLES = r"""
- name: Deliver the database password of web.service
  become: true
  zinrai.credstore.credential:
    name: web/db-password
    socket: /run/user/1000/secrets.sock

- name: Deliver several secrets and restart the service when one changed
  become: true
  zinrai.credstore.credential:
    name: "{{ item }}"
    socket: "{{ lookup('ansible.builtin.env', 'XDG_RUNTIME_DIR') }}/secrets.sock"
  loop:
    - web/db-password
    - shared/api-token
  notify: Restart web

- name: Set the socket once for a play
  hosts: web
  become: true
  module_defaults:
    zinrai.credstore.credential:
      socket: /run/user/1000/secrets.sock
  tasks:
    - name: Deliver the database password of web.service
      zinrai.credstore.credential:
        name: web/db-password
      register: delivered

    - name: Show where the credential is
      ansible.builtin.debug:
        msg: "{{ delivered.credential }} is in {{ delivered.path }}"
"""

RETURN = r"""
credential:
  description: The name of the credential on the host.
  type: str
  returned: success
  sample: web.db-password
path:
  description: The file that holds the encrypted credential.
  type: str
  returned: success
  sample: /etc/credstore.encrypted/web.db-password
"""

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.zinrai.credstore.plugins.module_utils._credstore import (
    CREDSTORE_DIR,
    KEY_DIR,
    CredentialError,
    answer_delivery,
    answer_key_request,
    require_root,
)


def main():
    # A task never reaches this module directly: the action plugin of the
    # same name calls it twice for one delivery, first for a key and then
    # with the value encrypted to that key.
    #
    # _key and _value carry the second call. The leading underscore keeps
    # them out of the documentation, as with _raw_params of
    # ansible.builtin.command, and the action plugin refuses a task that
    # sets them. _key names the file the first call kept the key in, and
    # _value is the value encrypted to it. no_log on what opens nothing once
    # the delivery is done: there is no reason to show them either.
    #
    # socket is declared, not used here: the action plugin reads it on the
    # controller, and the argument spec must agree with the documentation.
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type="str", required=True),
            socket=dict(type="path", required=True),
            _key=dict(type="str", no_log=True),
            _value=dict(type="str", no_log=True),
        ),
        required_together=[("_key", "_value")],
        supports_check_mode=True,
    )

    try:
        require_root()
        if module.params["_value"] is None:
            answer = answer_key_request(
                module, CREDSTORE_DIR, KEY_DIR, module.params["name"]
            )
        else:
            answer = answer_delivery(
                module,
                CREDSTORE_DIR,
                KEY_DIR,
                module.params["name"],
                module.params["_key"],
                module.params["_value"],
            )
    except CredentialError as e:
        module.fail_json(msg=str(e))

    module.exit_json(**answer)


if __name__ == "__main__":
    main()
