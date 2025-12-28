"""
Web Cache Poisoning Scanner Module
Tests for cache poisoning vulnerabilities
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class CachePoisoningScanner(BaseScanner):
    """Scanner for web cache poisoning vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run cache poisoning scan"""
        results = []

        # Test various cache poisoning techniques
        result = self._test_host_header_injection()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_x_forwarded_host()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_unkeyed_parameters()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_response_splitting()
        if result and result.vulnerable:
            results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='cache_poisoning',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No cache poisoning vulnerabilities detected'
            ))

        return results

    def _test_host_header_injection(self) -> ScanResult:
        """Test for Host header injection"""

        response = self.make_request(
            '/',
            headers={'Host': 'evil.com'}
        )

        if response:
            # Check if evil.com appears in response
            if 'evil.com' in response.text:
                # Check for cache headers
                cache_headers = ['X-Cache', 'CF-Cache-Status', 'Cache-Control']
                is_cached = any(h in response.headers for h in cache_headers)

                return self.create_result(
                    attack_type='cache_poisoning',
                    endpoint='/',
                    vulnerable=True,
                    severity=Severity.HIGH if is_cached else Severity.MEDIUM,
                    description='Host header injection (potential cache poisoning)',
                    payload='Host: evil.com',
                    evidence=f'Malicious host reflected in response{" (cacheable)" if is_cached else ""}',
                    recommendation='Validate Host header against whitelist. Do not use Host header in cached responses without validation. Configure cache to key on Host header.',
                    cwe='CWE-644',
                    owasp='A05:2021 - Security Misconfiguration'
                )

        return None

    def _test_x_forwarded_host(self) -> ScanResult:
        """Test for X-Forwarded-Host cache poisoning"""

        response = self.make_request(
            '/',
            headers={'X-Forwarded-Host': 'evil.com'}
        )

        if response and 'evil.com' in response.text:
            return self.create_result(
                attack_type='cache_poisoning',
                endpoint='/',
                vulnerable=True,
                severity=Severity.HIGH,
                description='X-Forwarded-Host header reflected (cache poisoning risk)',
                payload='X-Forwarded-Host: evil.com',
                evidence='X-Forwarded-Host value reflected in response',
                recommendation='Do not trust X-Forwarded-* headers without validation. Ensure cache keys include all headers that influence response.',
                cwe='CWE-644',
                owasp='A05:2021 - Security Misconfiguration'
            )

        return None

    def _test_unkeyed_parameters(self) -> ScanResult:
        """Test for unkeyed query parameters"""

        # Add cache-buster parameter
        response1 = self.make_request('/?cachebuster=123&utm_source=evil')
        response2 = self.make_request('/?cachebuster=456&utm_source=evil')

        if response1 and response2:
            # Check if utm_source is reflected but responses are cached the same
            if 'utm_source' in response1.text or 'evil' in response1.text:
                return self.create_result(
                    attack_type='cache_poisoning',
                    endpoint='/',
                    vulnerable=True,
                    severity=Severity.MEDIUM,
                    description='Unkeyed query parameter reflected (cache poisoning vector)',
                    payload='utm_source=evil (unkeyed parameter)',
                    evidence='Parameter influences response but may not be in cache key',
                    recommendation='Include all parameters that influence response content in cache key. Remove reflected parameters from response if not necessary.',
                    cwe='CWE-644',
                    owasp='A05:2021 - Security Misconfiguration'
                )

        return None

    def _test_response_splitting(self) -> ScanResult:
        """Test for HTTP response splitting via cache"""

        # CRLF injection payload
        payload = 'test\\r\\nX-Injected: evil'

        response = self.make_request(
            '/',
            headers={'X-Custom-Header': payload}
        )

        if response:
            # Check if CRLF was interpreted (would show in headers)
            if 'x-injected' in str(response.headers).lower():
                return self.create_result(
                    attack_type='cache_poisoning',
                    endpoint='/',
                    vulnerable=True,
                    severity=Severity.CRITICAL,
                    description='HTTP response splitting vulnerability',
                    payload=payload,
                    evidence='CRLF injection successful - header injected',
                    recommendation='Sanitize all headers. Reject requests with CRLF characters. Properly encode response headers.',
                    cwe='CWE-113',
                    owasp='A03:2021 - Injection'
                )

        return None
