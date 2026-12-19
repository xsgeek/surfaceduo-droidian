# A finger for password prompts and sudo

The lock screen takes a finger already (`../shell/sfduo-fingerprint`). These pieces let the same finger answer on-screen
password prompts (polkit: admin tasks, 1Password's system unlock) and `sudo`, and ask for the password before a finger
is added or removed.

| File | Goes to | What it does |
|---|---|---|
| `pam_sfduo_finger.c` | `/usr/lib/aarch64-linux-gnu/security/pam_sfduo_finger.so` | the login module: a finger, or on to the password |
| `sfduo-finger-admin` | `/usr/local/libexec/` | root service: checks the password, then adds or removes the finger itself |
| `sfduo-finger-admin.socket`, `@.service` | `/etc/systemd/system/` | start it for each request |
| `sfduo-password` | `/etc/pam.d/` | how it checks: the password only, no finger and no screen PIN |
| `sfduo-fingerprint.conf` | `/etc/dbus-1/system.d/` | keeps other programs from adding or removing fingers |
| `sfduo-fingers`, `com.xsgeek.sfduo.Fingers.desktop` | `/usr/local/bin/`, `/usr/local/share/applications/` | the Fingers app |

Turned on by one line at the top of `/etc/pam.d/polkit-1` (a copy of `/usr/lib/pam.d/polkit-1`), `sudo` and `sudo-i`:

    -auth [success=done abort=die default=ignore] pam_sfduo_finger.so

Build (flags in the project's build script; `-Wall -Wextra -Wconversion -Werror -fanalyzer` are clean):

    gcc -O2 -fPIC -shared -fvisibility=hidden -o pam_sfduo_finger.so pam_sfduo_finger.c -lpam -lsystemd

## Why not Droidian's libpam-fpd

It cannot be installed (a dependency is missing) and should not guard passwords: it runs shell commands as root, does not
check that the reader took its request, and believes an "identified" signal from anybody.

## What the module checks

- The phone is unlocked, its user is the one signed in on the screen, and the request does not come over SSH.
- A prompt has to come from phosh itself; `sudo` has to be in the foreground of a terminal.
- droidian-fpd has to be run by root; an answer counts only from that connection and after it accepted our request.
- 10 seconds or three wrong fingers, then the password. Typing ends the wait. Nothing typed early is shown.

## What it cannot do

- A harmful program that runs as the phone's user can start `sudo` in a terminal of its own and wait for the next touch.
  `sfduo-fingerprint` buzzes when the reader starts listening, so it is noticed, not prevented.
- Such a program can also pass for the shell with some effort. The module stops accidents and simple tricks.
- `/dev/hwbinder` is open to every program, because screen and sound need it, and droidian-fpd's password for the
  hardware's enrolment check is fixed and public. A program could start an enrolment past the rule here; somebody would
  still have to touch the reader for it.
- droidian-fpd serves one client at a time. After a client was killed outright it stays busy for up to 30 seconds.
