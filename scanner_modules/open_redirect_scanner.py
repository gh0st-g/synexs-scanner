"""
Open Redirect Scanner Module
"""

from typing import List
import urllib.parse
from .scanner_base import BaseScanner, ScanResult, Severity


class OpenRedirectScanner(BaseScanner):
    """Scanner for open redirect vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run open redirect scan"""
        results = []

        # Common redirect parameters
        redirect_params = [
            'redirect',
            'url',
            'next',
            'return',
            'returnUrl',
            'return_to',
            'continue',
            'destination',
            'goto',
            'target',
            'redir',
            'redirect_uri',
            'checkout_url',
        ]

        # Test endpoints commonly used for redirects
        endpoints = [
            '/login/',
            '/logout/',
            '/oauth/',
            '/auth/',
            '/redirect/',
            '/',
        ]

        for endpoint in endpoints:
            self.log(f"Testing open redirect on {endpoint}")

            for param in redirect_params:
                # Test different bypass techniques
                result = self._test_redirect_parameter(endpoint, param)
                if result and result.vulnerable:
                    results.append(result)
                    break  # Found vulnerability, move to next endpoint

        if not results:
            results.append(self.create_result(
                attack_type='open_redirect',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No open redirect vulnerabilities detected'
            ))

        return results

    def _test_redirect_parameter(self, endpoint: str, param: str) -> ScanResult:
        """Test a redirect parameter with various payloads"""

        # Malicious redirect payloads
        payloads = [
            # Direct external URL
            'https://evil.com',
            'http://attacker.com',

            # Protocol-relative URL
            '//evil.com',
            '//evil.com/',

            # Bypass attempts - null byte
            'https://evil.com%00.target.com',

            # Bypass attempts - @ symbol
            'https://target.com@evil.com',
            'https://target.com%40evil.com',

            # Bypass attempts - backslash
            'https://target.com\\evil.com',
            'https://target.com%5Cevil.com',

            # Bypass attempts - multiple slashes
            'https:///evil.com',
            '/\\/evil.com',

            # JavaScript protocol
            'javascript:alert(document.domain)',

            # Data URI
            'data:text/html,<script>alert(1)</script>',

            # Encoded variants
            urllib.parse.quote('https://evil.com', safe=''),
            urllib.parse.quote('//evil.com', safe=''),
        ]

        for payload in payloads:
            test_url = f"{endpoint}?{param}={payload}"

            response = self.make_request(test_url, allow_redirects=False)

            if not response:
                continue

            # Check for redirect response codes
            if response.status_code in [301, 302, 303, 307, 308]:
                location = response.headers.get('Location', '')

                # Check if redirected to external/malicious URL
                if self._is_external_redirect(location, payload):
                    return self.create_result(
                        attack_type='open_redirect',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.MEDIUM,
                        description=f'Open redirect vulnerability via {param} parameter',
                        payload=payload,
                        evidence=f'Redirects to: {location} (Status: {response.status_code})',
                        recommendation='Validate and sanitize redirect URLs. Use a whitelist of allowed domains. Implement indirect redirects with mapping. Avoid using user input directly in Location headers.',
                        cwe='CWE-601',
                        owasp='A01:2021 - Broken Access Control'
                    )

            # Check for meta refresh redirects in HTML
            if response.status_code == 200:
                if self._check_meta_redirect(response.text, payload):
                    return self.create_result(
                        attack_type='open_redirect',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.MEDIUM,
                        description=f'Open redirect via meta refresh tag in {param} parameter',
                        payload=payload,
                        evidence=f'Meta refresh redirect found in response',
                        recommendation='Validate redirect URLs before using them in meta refresh tags. Use whitelist validation.',
                        cwe='CWE-601',
                        owasp='A01:2021 - Broken Access Control'
                    )

            # Check for JavaScript-based redirects
            if response.status_code == 200:
                if self._check_javascript_redirect(response.text, payload):
                    return self.create_result(
                        attack_type='open_redirect',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.MEDIUM,
                        description=f'Open redirect via JavaScript in {param} parameter',
                        payload=payload,
                        evidence=f'JavaScript redirect found in response',
                        recommendation='Validate and sanitize URLs before using in window.location or similar JavaScript redirects.',
                        cwe='CWE-601',
                        owasp='A01:2021 - Broken Access Control'
                    )

        return None

    def _is_external_redirect(self, location: str, payload: str) -> bool:
        """Check if redirect location is external/malicious"""

        if not location:
            return False

        # Normalize location
        location_lower = location.lower()

        # Check for common external indicators
        external_indicators = [
            'evil.com',
            'attacker.com',
            '//evil',
            'javascript:',
            'data:',
        ]

        for indicator in external_indicators:
            if indicator in location_lower:
                return True

        # Check if location matches payload pattern
        if 'evil.com' in payload.lower() and 'evil.com' in location_lower:
            return True

        # Parse URLs to check domain
        try:
            parsed_location = urllib.parse.urlparse(location)
            parsed_target = urllib.parse.urlparse(self.target_url)

            # Check if domains differ
            if parsed_location.netloc and parsed_target.netloc:
                if parsed_location.netloc != parsed_target.netloc:
                    # External redirect
                    if 'evil' in parsed_location.netloc or 'attacker' in parsed_location.netloc:
                        return True
        except:
            pass

        return False

    def _check_meta_redirect(self, html: str, payload: str) -> bool:
        """Check if HTML contains meta refresh redirect to malicious URL"""

        html_lower = html.lower()

        # Look for meta refresh tags
        if 'meta' in html_lower and 'refresh' in html_lower:
            # Check if our payload or external domain is in the meta tag
            if 'evil.com' in html_lower or payload.lower() in html_lower:
                return True

        return False

    def _check_javascript_redirect(self, html: str, payload: str) -> bool:
        """Check if HTML contains JavaScript redirect to malicious URL"""

        html_lower = html.lower()

        # Common JavaScript redirect patterns
        js_redirect_patterns = [
            'window.location',
            'location.href',
            'location.replace',
            'document.location',
        ]

        for pattern in js_redirect_patterns:
            if pattern in html_lower:
                # Check if our payload or external domain is near the redirect code
                # Simple heuristic: check if evil domain appears within 200 chars
                pattern_index = html_lower.find(pattern)
                if pattern_index != -1:
                    context = html_lower[pattern_index:pattern_index + 200]
                    if 'evil.com' in context or payload[:20].lower() in context:
                        return True

        return False
