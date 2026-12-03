import importlib.util
from html.parser import HTMLParser
from pathlib import Path
import unittest
import re

spec = importlib.util.spec_from_file_location('preview', Path(__file__).with_name('build-apple-wallet-preview.py'))
preview = importlib.util.module_from_spec(spec); spec.loader.exec_module(preview)


class PreviewBoundary(unittest.TestCase):
    def test_every_bundled_asset_name_is_supported_by_native_loader(self):
        swift = (preview.ROOT / 'components/apple/WalletApp/IMortalWalletApp.swift').read_text()
        allowed = set(re.search(r'CharacterSet\(charactersIn: "([^"]+)"\)', swift).group(1))
        for name in preview.ASSETS.values():
            self.assertTrue(set(name) <= allowed, name)
            self.assertNotIn('..', name)
    def test_only_bundled_intro_video_is_preserved(self):
        parser = preview.Preview(include_catalog=False)
        parser.feed((preview.PUBLIC / 'index.html').read_text(encoding='utf-8'))
        html = ''.join(parser.out)
        self.assertIn('<video id="intro-video"', html)
        self.assertIn('<source src="intro.mp4" type="video/mp4">', html)
        self.assertIn('</video>', html)
        self.assertNotIn('id="qr-video"', html)
        self.assertIn("media-src 'self'", preview.CSP)
    def pages(self):
        for name in ('index.html', 'wallet.html'):
            parser = preview.Preview()
            parser.feed((preview.PUBLIC / name).read_text(encoding='utf-8'))
            yield ''.join(parser.out)

    def test_production_scripts_and_form_destinations_are_removed(self):
        for html in self.pages():
            self.assertNotIn('/auth/web/login', html)
            self.assertNotIn('src="/auth.js', html)
            self.assertNotIn('type="module"', html)
            self.assertNotIn('action="https://', html)
            self.assertIn('src="background.png"', html)
            self.assertIn('form-action &#x27;none&#x27;', html)
            self.assertIn('connect-src &#x27;none&#x27;', html)

    def test_credentials_disabled_but_presentation_controls_enabled(self):
        class Audit(HTMLParser):
            def handle_starttag(self, tag, attrs):
                fields = dict(attrs)
                if tag in ('input', 'textarea') and fields.get('type') != 'search':
                    if 'disabled' not in fields:
                        raise AssertionError('Enabled operation: ' + str(fields.get('id')))
                if tag in ('button', 'select') and 'disabled' in fields:
                    raise AssertionError('Disabled presentation control: ' + str(fields.get('id')))
        for html in self.pages():
            Audit().feed(html)

    def test_executable_markup_and_form_input_defaults_are_removed(self):
        parser = preview.Preview()
        parser.feed('<script>alert(1)</script><form action="https://bad"><input onfocus="bad()" value="secret"><button onclick="bad()">go</button></form>')
        html = ''.join(parser.out)
        for forbidden in ('alert', 'https:', 'secret', 'onclick', 'onfocus'):
            self.assertNotIn(forbidden, html)

    def test_external_styles_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'CLOSED_PREVIEW_STYLES_REQUIRED'):
            preview.Preview().feed('<link rel="stylesheet" href="https://bad/style.css">')

    def test_coin_profile_logo_slot_is_preserved_without_external_url(self):
        parser = preview.Preview()
        parser.feed('<img id="coin-logo" src="https://unreviewed.invalid/image.png" alt="Coin">')
        html = ''.join(parser.out)
        self.assertIn('id="coin-logo"', html)
        self.assertIn('hidden', html)
        self.assertNotIn('src=', html)
        self.assertNotIn('unreviewed', html)

    def test_reviewed_social_links_and_images_are_preserved(self):
        parser = preview.Preview()
        parser.feed((preview.PUBLIC / 'index.html').read_text(encoding='utf-8'))
        html = ''.join(parser.out)
        self.assertIn('src="github.png"', html)
        self.assertIn('src="twitter.jpg"', html)
        self.assertIn('href="https://github.com/I-Mortal1"', html)
        self.assertIn('href="https://x.com/imortaltrade?s=11"', html)
        parser = preview.Preview(); parser.feed('<a href="https://unreviewed.invalid">other</a>')
        self.assertIn('aria-disabled="true"', ''.join(parser.out))


if __name__ == '__main__':
    unittest.main()
