==============================
zinrai.credstore Release Notes
==============================

.. contents:: Topics

v1.1.0
======

Security Fixes
--------------

- credential - keep the private key of a delivery in ``/run/zinrai.credstore`` on the host and remove it in the second step, instead of handing it to the controller sealed with the host key. A kept record of the module's arguments, such as ``ANSIBLE_DEBUG`` output or the input sudo records with ``log_input``, no longer gives the delivered value to whoever later obtains the host key.

Bugfixes
--------

- credential - fail before asking the host for a key when ``openssl`` is not on the controller, so that no key is left on the host.

v1.0.1
======

Bugfixes
--------

- credential - stop sealing the transit key with a lifetime of ten minutes and stop claiming it protects anything. Whoever holds the host key can open a sealed key at any time, since ``systemd-creds decrypt --timestamp=`` sets the time the lifetime is checked against.

v1.0.0
======

Release Summary
---------------

Initial release. The ``credential`` module delivers a secret from a Unix
socket on the controller into the systemd credstore of a host.

New Modules
-----------

- zinrai.credstore.credential - Deliver a secret from a Unix socket into the systemd credstore.
