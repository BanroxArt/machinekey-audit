# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Please do not open a public issue for it.

In scope: the machinekeyaudit package, its CLI and the examples.

Things worth a private report:

- Any path by which a key value, or enough of one to matter, reaches a report, stdout, stderr or an exception message.
- A crafted config file, .reg export or git repository that makes the tool hang, use unbounded memory, follow a link out of the tree, write anywhere other than the requested report paths, or run a program other than `git log`.
- A case where `diff` reports a rotation as shown when a key did not change.
