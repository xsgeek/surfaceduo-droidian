/* pam_sfduo_finger: accept a finger for on-screen prompts (polkit) and for sudo on the Surface Duo.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 *   -auth [success=done abort=die default=ignore] pam_sfduo_finger.so
 *
 * The answer is "yes" or "ask for the password"; a fault in here never keeps the password from working.
 * The module runs inside setuid programs: it starts no programs, reads nothing from the environment and takes no
 * options. It asks droidian-fpd on the system bus and believes an answer only when it comes from that very
 * connection, which root must own, after that connection has accepted our own request.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>

#define BUS_ADDRESS "unix:path=/run/dbus/system_bus_socket"
#define SHELL_EXE   "/usr/libexec/phosh"
#define FP_NAME     "org.droidian.fingerprint"
#define FP_PATH     "/org/droidian/fingerprint"
#define LOGIN_NAME  "org.freedesktop.login1"
#define SESSION_IF  "org.freedesktop.login1.Session"
#define WAIT_US     (10 * 1000000ULL)
#define CALL_US     (3 * 1000000ULL)
#define MAX_TRIES   3

typedef struct {
  pam_handle_t *pamh;
  sd_bus *bus;
  char *fp;             /* unique bus name of droidian-fpd */
  char *login;          /* unique bus name of logind */
  char *session_path;
  bool accepted;        /* droidian-fpd took our Identify */
  bool refused;
  bool idle;            /* it has finished with our request, or went away */
  bool identified;
  bool recheck;         /* the session changed: is it locked now? */
  bool typed;           /* a password arrived, or its sender went away */
  int tries;
} Ctx;

static uint64_t
now_us (void)
{
  struct timespec t;

  clock_gettime (CLOCK_MONOTONIC, &t);
  return (uint64_t) t.tv_sec * 1000000 + (uint64_t) t.tv_nsec / 1000;
}

/* The connection behind a bus name, if root owns it */
static char *
root_owner (sd_bus *bus, const char *name)
{
  sd_bus_message *m = NULL;
  const char *owner;
  char *ret = NULL;
  uint32_t uid;

  if (sd_bus_call_method (bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                          "GetNameOwner", NULL, &m, "s", name) >= 0 &&
      sd_bus_message_read (m, "s", &owner) > 0)
    ret = strdup (owner);
  m = sd_bus_message_unref (m);
  if (!ret)
    return NULL;

  if (sd_bus_call_method (bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                          "GetConnectionUnixUser", NULL, &m, "s", ret) < 0 ||
      sd_bus_message_read (m, "u", &uid) <= 0 || uid != 0) {
    free (ret);
    ret = NULL;
  }
  sd_bus_message_unref (m);
  return ret;
}

/* Not known counts as locked */
static bool
is_locked (Ctx *c)
{
  int locked = 1;

  if (sd_bus_get_property_trivial (c->bus, c->login, c->session_path, SESSION_IF, "LockedHint",
                                   NULL, 'b', &locked) < 0)
    return true;
  return locked != 0;
}

static int
on_reply (sd_bus_message *m, void *data, sd_bus_error *error)
{
  Ctx *c = data;
  int32_t reply = -1;

  (void) error;
  if (!sd_bus_message_is_method_error (m, NULL) && sd_bus_message_read (m, "i", &reply) > 0 && reply == 0)
    c->accepted = true;
  else
    c->refused = true;
  return 0;
}

/* Messages are handled in the order they were sent, so what another client's request left in the queue
 * comes before our reply and is ignored. */
static int
on_finger (sd_bus_message *m, void *data, sd_bus_error *error)
{
  Ctx *c = data;
  const char *s;

  (void) error;
  if (!c->accepted || c->idle)
    return 0;
  if (sd_bus_message_is_signal (m, FP_NAME, "Identified")) {
    c->identified = true;
  } else if (sd_bus_message_is_signal (m, FP_NAME, "ErrorInfo")) {
    if (sd_bus_message_read (m, "s", &s) > 0 && !strcmp (s, "FINGER_NOT_RECOGNIZED") && ++c->tries < MAX_TRIES)
      pam_info (c->pamh, "That finger is not known. Try again, or use your password.");
  } else if (sd_bus_message_is_signal (m, FP_NAME, "StateChanged")) {
    if (sd_bus_message_read (m, "s", &s) > 0 && !strcmp (s, "FPSTATE_IDLE"))
      c->idle = true;
  }
  return 0;
}

static int
on_owner_changed (sd_bus_message *m, void *data, sd_bus_error *error)
{
  Ctx *c = data;

  (void) m;
  (void) error;
  c->idle = true;
  return 0;
}

static int
on_session_changed (sd_bus_message *m, void *data, sd_bus_error *error)
{
  Ctx *c = data;

  (void) m;
  (void) error;
  c->recheck = true;
  return 0;
}

/* Is this a request the person in front of the phone can see? */
static bool
request_is_visible (pam_handle_t *pamh, bool sudo, uid_t uid, char **session)
{
  const void *rhost = NULL;
  char *own = NULL;
  char path[64], exe[PATH_MAX];
  struct stat st;
  ssize_t n;
  uid_t active;
  bool other;

  if (pam_get_item (pamh, PAM_RHOST, &rhost) != PAM_SUCCESS || (rhost && *(const char *) rhost))
    return false;

  if (sd_seat_get_active ("seat0", session, &active) < 0 || !*session || active != uid ||
      sd_session_is_remote (*session) != 0)
    return false;

  /* Programs started by the shell are in no login session of their own; one that is in another, such as SSH, is out */
  if (sd_pid_get_session (0, &own) >= 0) {
    other = strcmp (own, *session) != 0;
    free (own);
    if (other)
      return false;
  }

  if (sudo)
    return true;

  /* The prompt has to be the shell's own: anyone can register an agent that shows nothing */
  snprintf (path, sizeof path, "/proc/%d/exe", (int) getppid ());
  n = readlink (path, exe, sizeof exe - 1);
  if (n <= 0)
    return false;
  exe[n] = 0;
  snprintf (path, sizeof path, "/proc/%d", (int) getppid ());
  return !strcmp (exe, SHELL_EXE) && stat (path, &st) == 0 && st.st_uid == uid;
}

/* Waits for a finger, the password or the end of the time. Returns the signal that ended it, or 0 */
static int
wait_for_finger (Ctx *c, int in_fd, int sig_fd)
{
  uint64_t end = now_us () + WAIT_US, now, until, left;
  struct signalfd_siginfo si;
  int r;

  for (;;) {
    while ((r = sd_bus_process (c->bus, NULL)) > 0) {
      if (c->identified) {
        /* the finger may have been meant for the lock screen */
        if (is_locked (c))
          c->identified = false;
        return 0;
      }
      if (c->recheck) {
        c->recheck = false;
        if (is_locked (c))
          return 0;
      }
      if (c->idle || c->tries >= MAX_TRIES)
        return 0;
    }
    if (r < 0)
      return 0;

    now = now_us ();
    if (now >= end)
      return 0;
    left = end - now;
    if (sd_bus_get_timeout (c->bus, &until) >= 0 && until != UINT64_MAX)
      left = until <= now ? 0 : until - now < left ? until - now : left;

    struct pollfd p[3] = {
      { .fd = sd_bus_get_fd (c->bus), .events = (short) sd_bus_get_events (c->bus) },
      { .fd = sig_fd, .events = POLLIN },
      { .fd = in_fd, .events = POLLIN },
    };
    if (poll (p, 3, (int) ((left + 999) / 1000)) < 0) {
      if (errno == EINTR)
        continue;
      return 0;
    }
    if (p[1].revents && read (sig_fd, &si, sizeof si) == (ssize_t) sizeof si)
      return (int) si.ssi_signo;
    if (p[2].revents) {
      c->typed = true;  /* what came through a pipe stays there for the next module */
      return 0;
    }
  }
}

static int
ask (pam_handle_t *pamh, bool sudo, uid_t uid, const char *service)
{
  Ctx c = { .pamh = pamh };
  char *session = NULL;
  sd_bus_message *m = NULL;
  const char *s;
  int ret = PAM_IGNORE, tty = -1, sig_fd = -1, sig = 0;
  bool echo_off = false, blocked = false, asked = false;
  struct termios saved, quiet;
  struct stat st;
  sigset_t set, old;

  if (!request_is_visible (pamh, sudo, uid, &session))
    goto out;

  if (sudo) {
    /* on a terminal and in its foreground, or there is nobody to see it */
    tty = open ("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (tty < 0 || tcgetpgrp (tty) != getpgrp () || tcgetattr (tty, &saved) < 0)
      goto out;
  } else if (fstat (STDIN_FILENO, &st) < 0 || !(S_ISFIFO (st.st_mode) || S_ISSOCK (st.st_mode))) {
    goto out;
  }

  if (sd_bus_new (&c.bus) < 0 ||
      sd_bus_set_address (c.bus, BUS_ADDRESS) < 0 ||
      sd_bus_set_bus_client (c.bus, 1) < 0 ||
      sd_bus_set_method_call_timeout (c.bus, CALL_US) < 0 ||
      sd_bus_start (c.bus) < 0)
    goto out;

  if (!(c.login = root_owner (c.bus, LOGIN_NAME)) || !(c.fp = root_owner (c.bus, FP_NAME)))
    goto out;
  if (sd_bus_call_method (c.bus, c.login, "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                          "GetSession", NULL, &m, "s", session) < 0 ||
      sd_bus_message_read (m, "o", &s) <= 0 || !(c.session_path = strdup (s)))
    goto out;

  if (sd_bus_match_signal (c.bus, NULL, c.login, c.session_path, "org.freedesktop.DBus.Properties",
                           "PropertiesChanged", on_session_changed, &c) < 0 ||
      sd_bus_match_signal (c.bus, NULL, c.fp, FP_PATH, FP_NAME, NULL, on_finger, &c) < 0 ||
      sd_bus_add_match (c.bus, NULL,
                        "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',"
                        "member='NameOwnerChanged',arg0='" FP_NAME "'", on_owner_changed, &c) < 0)
    goto out;
  if (is_locked (&c))
    goto out;

  /* From here to the end a signal is kept until the terminal is restored and the reader is let go */
  sigemptyset (&set);
  sigaddset (&set, SIGINT);
  sigaddset (&set, SIGTERM);
  sigaddset (&set, SIGHUP);
  sigaddset (&set, SIGQUIT);
  sigaddset (&set, SIGTSTP);
  if (sigprocmask (SIG_BLOCK, &set, &old) < 0)
    goto out;
  blocked = true;
  if ((sig_fd = signalfd (-1, &set, SFD_CLOEXEC | SFD_NONBLOCK)) < 0)
    goto out;

  asked = true;
  if (sd_bus_call_method_async (c.bus, NULL, c.fp, FP_PATH, FP_NAME, "Identify", on_reply, &c, "") < 0)
    goto out;
  while (!c.accepted && !c.refused && !c.idle) {
    int r = sd_bus_process (c.bus, NULL);
    if (r < 0 || (r == 0 && sd_bus_wait (c.bus, CALL_US) < 0))
      goto out;
  }
  if (!c.accepted || c.idle)
    goto out;

  if (sudo) {
    quiet = saved;
    quiet.c_lflag &= ~(tcflag_t) ECHO;
    quiet.c_lflag |= ICANON | ECHONL;
    if (tcsetattr (tty, TCSAFLUSH, &quiet) < 0)
      goto out;
    echo_off = true;
  }
  if (pam_info (pamh, "%s", sudo ? "Touch the fingerprint reader, or press Enter to use your password."
                                 : "Touch the fingerprint reader, or type your password.") != PAM_SUCCESS)
    goto out;           /* it could not be shown */

  ret = PAM_AUTH_ERR;
  sig = wait_for_finger (&c, sudo ? tty : STDIN_FILENO, sig_fd);
  if (c.identified && !sig)
    ret = PAM_SUCCESS;
  pam_syslog (pamh, LOG_NOTICE, "%s: %s", service,
              ret == PAM_SUCCESS ? "finger accepted" : sig ? "interrupted" : "no finger, on to the password");

  if (!sudo && !c.identified && !c.typed && !sig)
    pam_info (pamh, "Type your password.");     /* sudo's own prompt follows, but a dialog would still ask for a finger */

out:
  /* let the reader go, whatever became of our request; droidian-fpd refuses an Abort that is not its client's */
  if (asked && !c.refused && !c.idle && !c.identified)
    sd_bus_call_method (c.bus, c.fp, FP_PATH, FP_NAME, "Abort", NULL, NULL, "");
  if (echo_off)
    tcsetattr (tty, TCSAFLUSH, &saved);
  if (sig_fd >= 0)
    close (sig_fd);
  if (blocked)
    sigprocmask (SIG_SETMASK, &old, NULL);
  if (sig) {
    raise (sig);
    if (sig != SIGTSTP)
      ret = PAM_ABORT;
  }
  sd_bus_message_unref (m);
  sd_bus_flush_close_unref (c.bus);
  if (tty >= 0)
    close (tty);
  free (c.login);
  free (c.fp);
  free (c.session_path);
  free (session);
  return ret;
}

PAM_EXTERN __attribute__ ((visibility ("default"))) int
pam_sm_authenticate (pam_handle_t *pamh, int flags, int argc, const char **argv)
{
  const void *service = NULL, *user = NULL;
  struct passwd pw, *found = NULL;
  char buf[4096];
  bool sudo;

  (void) argc;
  (void) argv;
  (void) flags;         /* sudo always says PAM_SILENT (its pam_silent setting) and shows messages all the same */
  if (geteuid () != 0)
    return PAM_IGNORE;
  if (pam_get_item (pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service)
    return PAM_IGNORE;
  sudo = !strcmp (service, "sudo") || !strcmp (service, "sudo-i");
  if (!sudo && strcmp (service, "polkit-1"))
    return PAM_IGNORE;
  if (pam_get_item (pamh, PAM_USER, &user) != PAM_SUCCESS || !user ||
      getpwnam_r (user, &pw, buf, sizeof buf, &found) != 0 || !found || pw.pw_uid == 0)
    return PAM_IGNORE;

  return ask (pamh, sudo, pw.pw_uid, service);
}

PAM_EXTERN __attribute__ ((visibility ("default"))) int
pam_sm_setcred (pam_handle_t *pamh, int flags, int argc, const char **argv)
{
  (void) pamh;
  (void) flags;
  (void) argc;
  (void) argv;
  return PAM_SUCCESS;
}
