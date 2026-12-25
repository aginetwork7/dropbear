""" Helpers for the tests of what this fork adds: a server per test, with its own arguments """
from contextlib import contextmanager
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time

import pytest

# Not the address of the shared server in test_dropbear.py
FORK_ADDR = "127.0.5.6"

@pytest.fixture
def fork_dir(request):
	if request.config.option.remote:
		pytest.skip("needs a local server")
	# Below the home directory, since the server refuses authorized_keys below a
	# directory that others can write to, like /tmp
	d = Path(tempfile.mkdtemp(prefix=".dbtest-", dir=Path.home()))
	(d / ".ssh").mkdir(mode=0o700)
	yield d
	shutil.rmtree(d)

class Server:
	def __init__(self, logfile):
		self.logfile = logfile

	def log(self):
		return self.logfile.read_text()

@contextmanager
def run_server(request, d, args, env=None):
	opt = request.config.option
	server = Server(d / "server.log")
	with server.logfile.open("w") as f:
		p = subprocess.Popen(
			opt.dropbear.split() + ["-F", "-E", "-p", f"{FORK_ADDR}:{opt.port}",
				"-P", str(d / "pid"), "-D", str(d / ".ssh")] + args,
			stderr=f, env=dict(os.environ, **(env or {})))
	try:
		# Wait until it has started listening
		for _ in range(100):
			if "Not backgrounding" in server.log():
				break
			assert p.poll() is None, server.log()
			time.sleep(0.1)
		else:
			pytest.fail("the server did not start: " + server.log())
		yield server
	finally:
		# A signal is lost when it arrives right before the server calls
		# select(), so repeat it
		for _ in range(20):
			p.terminate()
			try:
				p.wait(0.5)
				break
			except subprocess.TimeoutExpired:
				pass
		else:
			p.kill()
			p.wait()
			pytest.fail("the server did not stop")
	assert "Aiee, segfault" not in server.log()
