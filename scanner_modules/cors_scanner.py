"""
CORS Misconfiguration Scanner Module
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class CORSScanner(BaseScanner):
    """Scanner for CORS misconfiguration vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run CORS scan"""
        results = []

        # Test endpoints that commonly have CORS issues
        endpoints = [
            '/api/user/',
            '/api/data/',
            '/api/config/',
            '/',
        ]

        for endpoint in endpoints:
            self.log(f"Testing CORS on {endpoint}")

            # Test 1: Wildcard origin reflection
            result = self._test_wildcard_origin(endpoint)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 2: Arbitrary origin reflection
            result = self._test_origin_reflection(endpoint)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 3: Null origin accepted
            result = self._test_null_origin(endpoint)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 4: Credentials with wildcard
            result = self._test_credentials_with_wildcard(endpoint)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='cors',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No CORS misconfigurations detected'
            ))

        return results

    def _test_wildcard_origin(self, endpoint: str) -> ScanResult:
        """Test if server allows wildcard origin (*)"""

        response = self.make_request(
            endpoint,
            headers={'Origin': 'https://evil.com'}
        )

        if not response:
            return None

        acao = response.headers.get('Access-Control-Allow-Origin', '')
        acac = response.headers.get('Access-Control-Allow-Credentials', '')

        # Check for wildcard origin
        if acao == '*':
            severity = Severity.HIGH if acac.lower() == 'true' else Severity.MEDIUM

            return self.create_result(
                attack_type='cors',
                endpoint=endpoint,
                vulnerable=True,
                severity=severity,
                description='CORS misconfiguration: Wildcard (*) origin allowed',
                payload='Origin: https://evil.com',
                evidence=f'Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}',
                recommendation='Do not use wildcard (*) for Access-Control-Allow-Origin. Specify exact allowed origins. Never combine wildcard with credentials.',
                cwe='CWE-942',
                owasp='A05:2021 - Security Misconfiguration'
            )

        return None

    def _test_origin_reflection(self, endpoint: str) -> ScanResult:
        """Test if server reflects arbitrary origins"""

        malicious_origins = [
            'https://evil.com',
            'http://attacker.com',
            'https://malicious-site.net'
        ]

        for origin in malicious_origins:
            response = self.make_request(
                endpoint,
                headers={'Origin': origin}
            )

            if not response:
                continue

            acao = response.headers.get('Access-Control-Allow-Origin', '')
            acac = response.headers.get('Access-Control-Allow-Credentials', '')

            # Check if our malicious origin was reflected
            if acao == origin:
                severity = Severity.CRITICAL if acac.lower() == 'true' else Severity.HIGH

                return self.create_result(
                    attack_type='cors',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=severity,
                    description='CORS misconfiguration: Arbitrary origin reflected',
                    payload=f'Origin: {origin}',
                    evidence=f'Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}',
                    recommendation='Implement a whitelist of allowed origins. Do not blindly reflect the Origin header. Validate origins against a strict whitelist.',
                    cwe='CWE-942',
                    owasp='A05:2021 - Security Misconfiguration'
                )

        return None

    def _test_null_origin(self, endpoint: str) -> ScanResult:
        """Test if null origin is accepted"""

        response = self.make_request(
            endpoint,
            headers={'Origin': 'null'}
        )

        if not response:
            return None

        acao = response.headers.get('Access-Control-Allow-Origin', '')
        acac = response.headers.get('Access-Control-Allow-Credentials', '')

        # Check if null origin is accepted
        if acao == 'null':
            severity = Severity.HIGH if acac.lower() == 'true' else Severity.MEDIUM

            return self.create_result(
                attack_type='cors',
                endpoint=endpoint,
                vulnerable=True,
                severity=severity,
                description='CORS misconfiguration: null origin accepted',
                payload='Origin: null',
                evidence=f'Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}',
                recommendation='Never allow null origin. This can be exploited via sandboxed iframes and file:// URLs. Use a strict whitelist.',
                cwe='CWE-942',
                owasp='A05:2021 - Security Misconfiguration'
            )

        return None

    def _test_credentials_with_wildcard(self, endpoint: str) -> ScanResult:
        """Test for credentials allowed with overly permissive origins"""

        # Test with subdomain manipulation
        test_origins = [
            'https://evil.target.com',
            'https://target.com.evil.com',
            'https://attackertarget.com',
        ]

        for origin in test_origins:
            response = self.make_request(
                endpoint,
                headers={'Origin': origin}
            )

            if not response:
                continue

            acao = response.headers.get('Access-Control-Allow-Origin', '')
            acac = response.headers.get('Access-Control-Allow-Credentials', '')

            # Dangerous: credentials with non-exact match or wildcard patterns
            if acac.lower() == 'true' and acao:
                # Check for regex-based or loose matching
                if acao == origin or acao == '*':
                    return self.create_result(
                        attack_type='cors',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.CRITICAL,
                        description='CORS misconfiguration: Credentials allowed with permissive origin policy',
                        payload=f'Origin: {origin}',
                        evidence=f'Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true',
                        recommendation='When using credentials, use exact origin matching with a strict whitelist. Never use wildcards or regex patterns with credentials.',
                        cwe='CWE-942',
                        owasp='A05:2021 - Security Misconfiguration'
                    )

        return None

    def _test_insecure_methods(self, endpoint: str) -> ScanResult:
        """Test if dangerous HTTP methods are allowed"""

        response = self.make_request(
            endpoint,
            method='OPTIONS',
            headers={'Origin': 'https://evil.com'}
        )

        if not response:
            return None

        acam = response.headers.get('Access-Control-Allow-Methods', '')

        # Check for dangerous methods
        dangerous_methods = ['PUT', 'DELETE', 'PATCH', 'TRACE']
        allowed_dangerous = [m for m in dangerous_methods if m in acam.upper()]

        if allowed_dangerous:
            acao = response.headers.get('Access-Control-Allow-Origin', '')

            if acao and (acao == '*' or 'evil.com' in acao):
                return self.create_result(
                    attack_type='cors',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description=f'CORS misconfiguration: Dangerous methods allowed: {", ".join(allowed_dangerous)}',
                    payload=f'Origin: https://evil.com, Methods: {acam}',
                    evidence=f'Access-Control-Allow-Methods: {acam}, Access-Control-Allow-Origin: {acao}',
                    recommendation='Restrict allowed HTTP methods to only those necessary (typically GET, POST). Never allow dangerous methods like DELETE or PUT without strict origin validation.',
                    cwe='CWE-942',
                    owasp='A05:2021 - Security Misconfiguration'
                )

        return None
