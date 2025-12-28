"""
Prototype Pollution Scanner Module
Tests for JavaScript/Node.js prototype pollution vulnerabilities
"""

from typing import List
import json
from .scanner_base import BaseScanner, ScanResult, Severity


class PrototypePollutionScanner(BaseScanner):
    """Scanner for prototype pollution vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run prototype pollution scan"""
        results = []

        # API endpoints that process JSON
        endpoints = [
            '/api/config/',
            '/api/settings/',
            '/api/update/',
            '/api/merge/',
        ]

        for endpoint in endpoints:
            self.log(f"Testing prototype pollution on {endpoint}")

            result = self._test_prototype_pollution(endpoint)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='prototype_pollution',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No prototype pollution vulnerabilities detected'
            ))

        return results

    def _test_prototype_pollution(self, endpoint: str) -> ScanResult:
        """Test for prototype pollution via __proto__"""

        # Prototype pollution payloads
        payloads = [
            {
                "__proto__": {
                    "polluted": "true",
                    "isAdmin": True
                }
            },
            {
                "constructor": {
                    "prototype": {
                        "polluted": "true"
                    }
                }
            },
            {
                "__proto__": {
                    "admin": True,
                    "role": "administrator"
                },
                "name": "test"
            }
        ]

        for payload in payloads:
            # Send POST with prototype pollution payload
            response = self.make_request(
                endpoint,
                method='POST',
                data=json.dumps(payload),
                headers={'Content-Type': 'application/json'}
            )

            if response and response.status_code in [200, 201, 202]:
                # Try to verify pollution by accessing a polluted property
                verify_response = self.make_request(endpoint)

                if verify_response:
                    response_lower = verify_response.text.lower()

                    # Check for indicators of pollution
                    if 'polluted' in response_lower or 'isadmin' in response_lower:
                        return self.create_result(
                            attack_type='prototype_pollution',
                            endpoint=endpoint,
                            vulnerable=True,
                            severity=Severity.HIGH,
                            description='Prototype pollution vulnerability detected',
                            payload=json.dumps(payload)[:200],
                            evidence='__proto__ manipulation accepted',
                            recommendation='Sanitize user input before merging objects. Use Object.create(null) for objects without prototype. Implement JSON schema validation. Avoid recursive merge operations on untrusted data.',
                            cwe='CWE-1321',
                            owasp='A08:2021 - Software and Data Integrity Failures'
                        )

            # Check error messages for prototype pollution indicators
            if response and 'proto' in response.text.lower():
                return self.create_result(
                    attack_type='prototype_pollution',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.MEDIUM,
                    description='Potential prototype pollution (error message indicates __proto__ processing)',
                    payload=json.dumps(payload)[:200],
                    evidence='Server processes __proto__ property',
                    recommendation='Filter out __proto__, constructor, and prototype properties from user input. Use safe object merge libraries.',
                    cwe='CWE-1321',
                    owasp='A08:2021 - Software and Data Integrity Failures'
                )

        return None
