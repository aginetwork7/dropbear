""" ssh-mldsa44-ed25519 as host key, login key and agent key """
from base64 import b64decode
import getpass
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading

import pytest

from forkserver import FORK_ADDR, fork_dir, run_server

KEYTYPE = "ssh-mldsa44-ed25519"
SIGNATURE_LEN = 2420 + 64
# MLDSA44_ED25519_PRIV_FILENAME
DEFAULT_HOST_KEY = Path("/custom/agi7/factory/dropbear_mldsa44-ed25519_host_key")

@pytest.fixture(autouse=True)
def needs_mldsa(request):
	opt = request.config.option
	r = subprocess.run(opt.dbclient.split() + ["-Q", "sig"], capture_output=True, text=True)
	if KEYTYPE not in r.stdout + r.stderr:
		pytest.skip("built without ML-DSA")

def public_key(request, keyfile):
	r = subprocess.run(request.config.option.dropbearkey.split() + ["-y", "-f", str(keyfile)],
		check=True, capture_output=True, text=True)
	line = [l for l in r.stdout.splitlines() if l.startswith(("ssh-", "ecdsa-"))][0]
	return " ".join(line.split()[:2])

def make_key(request, keyfile, keytype="mldsa44-ed25519"):
	subprocess.run(request.config.option.dropbearkey.split() + ["-t", keytype, "-f", str(keyfile)],
		check=True, capture_output=True)
	return public_key(request, keyfile)

def authorize(home, pubkey):
	f = home / ".ssh/authorized_keys"
	f.write_text(pubkey + "\n")
	# Refused when others can write to it, whatever the umask is
	f.chmod(0o600)

def connect(request, home, *args, **env):
	opt = request.config.option
	e = dict(os.environ, HOME=str(home), **env)
	if "SSH_AUTH_SOCK" not in env:
		e.pop("SSH_AUTH_SOCK", None)
	return subprocess.run(
		opt.dbclient.split() + ["-o", "BatchMode=yes", "-p", opt.port, *args,
			f"{getpass.getuser()}@{FORK_ADDR}", "echo in"],
		env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)

def test_keygen(request, tmp_path):
	key = tmp_path / "key"
	pub = make_key(request, key)
	assert pub.startswith(KEYTYPE + " ")
	assert public_key(request, key) == pub
	assert make_key(request, tmp_path / "key2") != pub

def test_login(request, fork_dir):
	host = make_key(request, fork_dir / "host")
	client = make_key(request, fork_dir / "client")
	other = make_key(request, fork_dir / "other")
	authorize(fork_dir, client)
	known_hosts = fork_dir / ".ssh/known_hosts"
	strict = ["-o", "StrictHostKeyChecking=yes"]

	with run_server(request, fork_dir, ["-s", "-r", str(fork_dir / "host")]) as server:
		known_hosts.write_text(f"{FORK_ADDR} {host}\n")
		r = connect(request, fork_dir, *strict, "-i", str(fork_dir / "client"))
		assert r.stdout == "in\n", r.stderr

		# A key that is not authorized
		r = connect(request, fork_dir, *strict, "-i", str(fork_dir / "other"))
		assert r.returncode != 0 and r.stdout == ""

		# A server that has another key than expected
		known_hosts.write_text(f"{FORK_ADDR} {other}\n")
		r = connect(request, fork_dir, *strict, "-i", str(fork_dir / "client"))
		assert r.returncode != 0 and r.stdout == ""
		assert "ost key mismatch" in r.stderr

class GarbageAgent:
	""" Offers a public key, and answers a sign request with a signature of
	the right size that is not valid """
	def __init__(self, path, pubkey):
		self.blob = b64decode(pubkey.split()[1])
		self.signed = 0
		self.sock = socket.socket(socket.AF_UNIX)
		self.sock.bind(str(path))
		self.sock.listen()
		threading.Thread(target=self.run, daemon=True).start()

	@staticmethod
	def string(b):
		return struct.pack(">I", len(b)) + b

	def run(self):
		while True:
			try:
				c, _ = self.sock.accept()
			except OSError:
				return
			with c, c.makefile("rb") as f:
				while True:
					head = f.read(4)
					if len(head) < 4:
						break
					request = f.read(struct.unpack(">I", head)[0])
					if request[0] == 11: # SSH_AGENTC_REQUEST_IDENTITIES
						reply = b"\x0c" + struct.pack(">I", 1) + self.string(self.blob) + self.string(b"key")
					elif request[0] == 13: # SSH_AGENTC_SIGN_REQUEST
						self.signed += 1
						sig = self.string(KEYTYPE.encode()) + self.string(b"\x55" * SIGNATURE_LEN)
						reply = b"\x0e" + self.string(sig)
					else:
						reply = b"\x05"
					c.sendall(self.string(reply))

def test_agent_signature_size(request, fork_dir):
	"""
	dbclient used to exit while it read an ML-DSA signature from an agent,
	because its buffer was too small. The signature has to reach the server,
	which refuses it.
	"""
	make_key(request, fork_dir / "host")
	client = make_key(request, fork_dir / "client")
	authorize(fork_dir, client)
	agent = GarbageAgent(fork_dir / "agent", client)
	try:
		with run_server(request, fork_dir, ["-s", "-r", str(fork_dir / "host")]) as server:
			r = connect(request, fork_dir, "-y", SSH_AUTH_SOCK=str(fork_dir / "agent"))
	finally:
		agent.sock.close()
	assert agent.signed == 1
	assert r.returncode != 0 and r.stdout == ""
	assert "No auth methods could be used" in r.stderr
	assert "bad signature" in server.log()

@pytest.mark.skipif(not os.access(DEFAULT_HOST_KEY.parent, os.W_OK),
	reason=f"{DEFAULT_HOST_KEY.parent} is not writable")
def test_generate_host_key(request, fork_dir):
	""" -R makes a missing key when a client asks for it """
	if DEFAULT_HOST_KEY.exists():
		pytest.skip(f"{DEFAULT_HOST_KEY} exists")
	client = make_key(request, fork_dir / "client")
	authorize(fork_dir, client)
	try:
		with run_server(request, fork_dir, ["-s", "-R"]) as server:
			for _ in range(2):
				# The first login adds the key to known_hosts, the second one checks it
				r = connect(request, fork_dir, "-y", "-i", str(fork_dir / "client"))
				assert r.stdout == "in\n", r.stderr
		assert server.log().count("Generated hostkey") == 1
		assert public_key(request, DEFAULT_HOST_KEY) in (fork_dir / ".ssh/known_hosts").read_text()
	finally:
		DEFAULT_HOST_KEY.unlink(missing_ok=True)
