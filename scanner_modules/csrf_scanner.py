"""
Cross-Site Request Forgery (CSRF) Scanner Module
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class CSRFScanner(BaseScanner):
    """Scanner for CSRF vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run CSRF scan"""
        results = []

        # Test common endpoints that should have CSRF protection
        endpoints = [
            ('/api/transfer/', 'POST', {'amount': '100', 'to': 'attacker'}),
            ('/api/delete/', 'POST', {'id': '1'}),
            ('/api/update/', 'POST', {'email': 'attacker@evil.com'}),
            ('/settings/', 'POST', {'password': 'newpass'}),
            ('/profile/', 'POST', {'bio': 'hacked'}),
            ('/admin/users/', 'DELETE', {}),
        ]

        for endpoint, method, data in endpoints:
            self.log(f"Testing CSRF on {method} {endpoint}")

            # Test 1: Check if state-changing operation works without CSRF token
            result = self._test_missing_csrf_token(endpoint, method, data)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 2: Check if CSRF token validation is present
            result = self._test_csrf_token_validation(endpoint, method, data)
            if result and result.vulnerable:
                results.append(result)

        # Test 3: Check for SameSite cookie attribute
        result = self._test_samesite_cookies()
        if result and result.vulnerable:
            results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='csrf',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No CSRF vulnerabilities detected'
            ))

        return results

    def _test_missing_csrf_token(self, endpoint: str, method: str, data: dict) -> ScanResult:
        """Test if state-changing operations accept requests without CSRF token"""

        # First, try without any token or referer
        response = self.make_request(
            endpoint,
            method=method,
            data=data,
            headers={'Referer': 'http://evil.com'}
        )

        if not response:
            return None

        # Check if request was accepted (200, 201, 302, etc.)
        if response.status_code in [200, 201, 202, 204, 302, 303]:
            # Check for common error messages that indicate rejection
            error_indicators = [
                'csrf token missing',
                'csrf validation failed',
                'invalid token',
                'forbidden',
                'unauthorized'
            ]

            if not self.check_response(response, error_indicators):
                return self.create_result(
                    attack_type='csrf',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description=f'CSRF vulnerability: {method} request to {endpoint} accepted without CSRF token',
                    payload=f'{method} {endpoint} with data: {data}',
                    evidence=f'Status: {response.status_code}, Response: {response.text[:200]}',
                    recommendation='Implement CSRF tokens for all state-changing operations. Use synchronizer token pattern or double-submit cookie.',
                    cwe='CWE-352',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None

    def _test_csrf_token_validation(self, endpoint: str, method: str, data: dict) -> ScanResult:
        """Test if CSRF token validation can be bypassed"""

        # Get initial page to extract CSRF token
        get_response = self.make_request(endpoint.replace('/api/', '/'))

        if not get_response:
            return None

        # Try with invalid token
        data_with_invalid_token = data.copy()
        data_with_invalid_token['csrf_token'] = 'invalid_token_12345'

        response = self.make_request(
            endpoint,
            method=method,
            data=data_with_invalid_token
        )

        if response and response.status_code in [200, 201, 202, 204, 302, 303]:
            error_indicators = ['csrf', 'token', 'invalid', 'forbidden']

            if not self.check_response(response, error_indicators):
                return self.create_result(
                    attack_type='csrf',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description=f'Weak CSRF protection: Invalid token accepted for {method} {endpoint}',
                    payload=f'Invalid CSRF token: {data_with_invalid_token["csrf_token"]}',
                    evidence=f'Status: {response.status_code}',
                    recommendation='Ensure CSRF tokens are properly validated server-side. Reject requests with missing or invalid tokens.',
                    cwe='CWE-352',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None

    def _test_samesite_cookies(self) -> ScanResult:
        """Test if session cookies have SameSite attribute"""

        response = self.make_request('/')

        if not response:
            return None

        # Check Set-Cookie headers
        cookies = response.headers.get('Set-Cookie', '')

        if cookies:
            # Check for session cookies without SameSite
            session_indicators = ['session', 'auth', 'token', 'sid']

            for indicator in session_indicators:
                if indicator.lower() in cookies.lower():
                    if 'samesite' not in cookies.lower():
                        return self.create_result(
                            attack_type='csrf',
                            endpoint=self.target_url,
                            vulnerable=True,
                            severity=Severity.MEDIUM,
                            description='Session cookies missing SameSite attribute - vulnerable to CSRF',
                            payload='Cookie header analysis',
                            evidence=f'Set-Cookie: {cookies[:200]}',
                            recommendation='Set SameSite=Lax or SameSite=Strict on all session cookies. Example: Set-Cookie: sessionid=...; SameSite=Strict; Secure; HttpOnly',
                            cwe='CWE-352',
                            owasp='A01:2021 - Broken Access Control'
                        )

        return None
