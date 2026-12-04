"""Unit tests for scrub.py.

Every token-shaped string is built at runtime by concatenation, so no file in this
repository holds anything that looks like a real secret.
"""
import unittest

import scrub


def fake(prefix, n=32, alphabet='a1B2c3D4e5F6g7H8'):
    """A fake token: prefix + n characters from a fixed mixed alphabet."""
    return prefix + (alphabet * (n // len(alphabet) + 1))[:n]


FAKES = {
    'Stripe-style secret key': fake('sk_' + 'live_', 24),
    'GitHub token': fake('gh' + 'p_', 36),
    'Slack token': fake('xo' + 'xb-', 24),
    'OpenAI/Anthropic-style key': fake('sk' + '-ant-', 40),
    'AWS access key id': 'AK' + 'IA' + 'Q7ZK3M9TX2WB5HDN',
    'Google API key': fake('AI' + 'za', 35),
}


class TokenShapes(unittest.TestCase):
    def test_each_token_shape_is_redacted_and_then_clean(self):
        for kind, value in FAKES.items():
            with self.subTest(kind=kind):
                text = f'config:\n  value: {value}\n'
                self.assertIn(kind, scrub.leftovers(text))
                clean = scrub.scrub(text)
                self.assertNotIn(value, clean)
                self.assertIn(scrub.REDACTED, clean)
                self.assertEqual(scrub.leftovers(clean), [])

    def test_private_key_block(self):
        block = '-----BEGIN ' + 'PRIVATE KEY-----\n' + fake('', 64) + '\n-----END ' + 'PRIVATE KEY-----'
        clean = scrub.scrub('key = """' + block + '"""')
        self.assertNotIn(fake('', 64), clean)
        self.assertEqual(scrub.leftovers(clean), [])

    def test_bearer_header_keeps_the_word_bearer(self):
        clean = scrub.scrub('Authorization: Bearer ' + fake('', 40))
        self.assertEqual(clean, 'Authorization: Bearer ' + scrub.REDACTED)

    def test_url_password(self):
        url = 'postgres://app:' + fake('', 14) + '@db.example.com/main'
        clean = scrub.scrub(url)
        self.assertEqual(clean, 'postgres://app:' + scrub.REDACTED + '@db.example.com/main')
        self.assertEqual(scrub.leftovers(clean), [])


class NameValueSecrets(unittest.TestCase):
    def test_quoted_and_env_style_assignments(self):
        v1, v2, v3 = fake('', 24), fake('', 20, 'Zy9Xw8Vu7Ts6Rq5P'), fake('', 18, 'm4N5o6P7q8R9s0T1')
        text = f'API_KEY = "{v1}"\nclient_secret: \'{v2}\'\nexport DB_PASSWORD={v3}\n'
        clean = scrub.scrub(text)
        for v in (v1, v2, v3):
            self.assertNotIn(v, clean)
        self.assertIn('API_KEY = "<redacted>"', clean)
        self.assertEqual(scrub.leftovers(clean), [])

    def test_placeholders_and_plain_words_are_kept(self):
        text = ('API_KEY = "your-api-key-goes-here"\n'
                'token = "xxxxxxxxxxxxxxxxxxxx"\n'
                'password_hint = "the-name-of-the-first-pet"\n'
                'build_id = "Z9y8X7w6V5u4T3s2R1"\n')   # random, but the name is not a credential name
        self.assertEqual(scrub.scrub(text), text)
        self.assertEqual(scrub.leftovers(text), [])


class SecretFiles(unittest.TestCase):
    def test_file_names(self):
        for name in ('.env', '.env.local', 'server.pem', 'id_ed25519', '.netrc', 'credentials.json',
                     'deploy-service-account.json', '.npm-token'):
            self.assertTrue(scrub.SECRET_FILE.search(name), name)
        for name in ('.env.example', 'README.md', 'tokenizer.py', 'keys.md'):
            self.assertFalse(scrub.SECRET_FILE.search(name), name)

    def test_harvest_env_and_json(self):
        v = fake('', 20)
        env = f'# comment\nDB_PASSWORD={v}\nSHORT=abc\n'
        self.assertEqual(scrub.harvest_secret_file(env), [('DB_PASSWORD', v)])
        self.assertEqual(scrub.harvest_secret_file('{"private_value": "' + v + '"}'), [('private_value', v)])

    def test_known_values_are_redacted_anywhere(self):
        v = fake('', 20)
        known = scrub.values_pattern({v})
        text = f'I pasted it here by mistake: {v} (oops)'
        self.assertEqual(scrub.leftovers(text, known), ['a known secret value'])
        self.assertEqual(scrub.scrub(text, known), 'I pasted it here by mistake: <redacted> (oops)')


if __name__ == '__main__':
    unittest.main()
