import os
import subprocess
import tempfile
import unittest

import penelope


class ShellTarget:
	_upload_via_http = penelope.Session._upload_via_http

	def __init__(self, client):
		self._host = '127.0.0.1'
		self.bin = {'curl': '/usr/bin/curl' if client == 'curl' else None,
		            'wget': '/usr/bin/wget' if client == 'wget' else None}

	def exec(self, command, value=False, timeout=None):
		result = subprocess.run(command, shell=True, executable='/bin/sh',
		                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
		return result.stdout.decode().strip() if result.returncode == 0 else False


class HTTPUploadTests(unittest.TestCase):
	def test_curl_and_wget_transfer_binary_archive(self):
		data = os.urandom(1024 * 1024)
		for client in ('curl', 'wget'):
			with self.subTest(client=client), tempfile.TemporaryDirectory() as directory:
				remote_temp = os.path.join(directory, 'archive.tar.gz')
				target = ShellTarget(client)
				self.assertTrue(target._upload_via_http(data, remote_temp))
				with open(remote_temp, 'rb') as archive:
					self.assertEqual(archive.read(), data)

	def test_parallel_transfer_reports_progress(self):
		data = os.urandom(8 * 1024 * 1024)
		with tempfile.TemporaryDirectory() as directory:
			remote_temp = os.path.join(directory, 'archive.tar.gz')
			progress = []
			target = ShellTarget('curl')
			self.assertTrue(target._upload_via_http(data, remote_temp, progress.append))
			self.assertEqual(sum(progress), len(data))
			self.assertGreater(len(progress), 1)
			with open(remote_temp, 'rb') as archive:
				self.assertEqual(archive.read(), data)

	def test_no_http_client_uses_existing_transfer(self):
		self.assertFalse(ShellTarget(None)._upload_via_http(b'data', '/tmp/unused'))

	def test_failed_http_client_uses_existing_transfer(self):
		with tempfile.TemporaryDirectory() as directory:
			remote_temp = os.path.join(directory, 'archive.tar.gz')
			target = ShellTarget('curl')
			target.bin['curl'] = '/no/such/curl'
			self.assertFalse(target._upload_via_http(b'data', remote_temp))


if __name__ == '__main__':
	unittest.main()
