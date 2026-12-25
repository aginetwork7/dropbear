"""
This fork accepts only the password given with -M, never the one of the system.
"""
import getpass
import os
import subprocess

import pytest

from forkserver import FORK_ADDR, fork_dir, run_server

PASSWORD = "correct-horse"

def login(request, home, password):
	opt = request.config.option
	env = dict(os.environ, HOME=str(home), DROPBEAR_PASSWORD=password)
	env.pop("SSH_AUTH_SOCK", None)
	return subprocess.run(
		opt.dbclient.split() + ["-y", "-p", opt.port, f"{getpass.getuser()}@{FORK_ADDR}", "echo in"],
		env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)

@pytest.mark.parametrize("args, password, accepted, logged", [
	(["-M", PASSWORD], PASSWORD, True, "Password auth succeeded"),
	(["-M", PASSWORD], "wrong", False, "Bad password attempt"),
	(["-M", PASSWORD], PASSWORD + "x", False, "Bad password attempt"),
	(["-M", PASSWORD], PASSWORD[:-1], False, "Bad password attempt"),
	([], PASSWORD, False, "no -M password is set"),
	(["-M", ""], PASSWORD, False, "no -M password is set"),
	(["-s", "-M", PASSWORD], PASSWORD, False, ""),
])
def test_password(request, fork_dir, args, password, accepted, logged):
	with run_server(request, fork_dir, ["-r", request.config.option.hostkey] + args) as server:
		r = login(request, fork_dir, password)
	assert (r.returncode == 0) == accepted, r.stderr
	assert (r.stdout == "in\n") == accepted
	assert logged in server.log()
	# The submitted password is never logged (QA-2464)
	assert password not in server.log()

@pytest.mark.parametrize("args, warned", [
	([], True),
	(["-M", ""], True),
	(["-M", PASSWORD], False),
	(["-s"], False),
])
def test_missing_password_warning(request, fork_dir, args, warned):
	with run_server(request, fork_dir, ["-r", request.config.option.hostkey] + args) as server:
		login(request, fork_dir, "x")
	# Once at startup, not for each connection
	assert server.log().count("No -M password is set") == (1 if warned else 0)
