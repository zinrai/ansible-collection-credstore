==============================
zinrai.credstore Release Notes
==============================

.. contents:: Topics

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
