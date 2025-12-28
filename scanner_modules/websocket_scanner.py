"""
WebSocket Security Scanner Module
Tests for WebSocket-specific vulnerabilities
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class WebSocketScanner(BaseScanner):
    """Scanner for WebSocket vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run WebSocket scan"""
        results = []

        # Common WebSocket endpoints
        ws_endpoints = [
            '/ws/',
            '/websocket/',
            '/socket/',
            '/api/ws/',
            '/chat/',
        ]

        for endpoint in ws_endpoints:
            self.log(f"Testing WebSocket on {endpoint}")

            # Test 1: Missing origin validation
            result = self._test_origin_validation(endpoint)
            if result and result.vulnerable:
                results.append(result)

            # Test 2: CSWSH (Cross-Site WebSocket Hijacking)
            result = self._test_cswsh(endpoint)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='websocket',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No WebSocket vulnerabilities detected or no WebSocket endpoints found'
            ))

        return results

    def _test_origin_validation(self, endpoint: str) -> ScanResult:
        """Test if WebSocket validates Origin header"""

        # Try with malicious origin
        response = self.make_request(
            endpoint,
            headers={
                'Upgrade': 'websocket',
                'Connection': 'Upgrade',
                'Sec-WebSocket-Version': '13',
                'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
                'Origin': 'http://evil.com'
            }
        )

        if response:
            # 101 Switching Protocols means WebSocket accepted
            if response.status_code == 101:
                return self.create_result(
                    attack_type='websocket',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description='WebSocket missing Origin validation',
                    payload='Origin: http://evil.com',
                    evidence='WebSocket upgrade accepted from malicious origin',
                    recommendation='Validate Origin header on WebSocket connections. Only allow trusted origins. Implement CSRF tokens for WebSocket handshake.',
                    cwe='CWE-346',
                    owasp='A05:2021 - Security Misconfiguration'
                )

        return None

    def _test_cswsh(self, endpoint: str) -> ScanResult:
        """Test for Cross-Site WebSocket Hijacking"""

        # Test without authentication
        response = self.make_request(
            endpoint,
            headers={
                'Upgrade': 'websocket',
                'Connection': 'Upgrade',
                'Sec-WebSocket-Version': '13',
                'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='
            }
        )

        if response and response.status_code == 101:
            # Check if WebSocket requires authentication
            return self.create_result(
                attack_type='websocket',
                endpoint=endpoint,
                vulnerable=True,
                severity=Severity.MEDIUM,
                description='WebSocket accepts connections without proper authentication',
                payload='Unauthenticated WebSocket upgrade',
                evidence='WebSocket connection established without authentication',
                recommendation='Require authentication for WebSocket connections. Validate session/token before upgrade.',
                cwe='CWE-306',
                owasp='A07:2021 - Identification and Authentication Failures'
            )

        return None
