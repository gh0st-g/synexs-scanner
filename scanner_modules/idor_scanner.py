"""
Insecure Direct Object Reference (IDOR) Scanner Module
"""

from typing import List
import re
from .scanner_base import BaseScanner, ScanResult, Severity


class IDORScanner(BaseScanner):
    """Scanner for IDOR vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run IDOR scan"""
        results = []

        # Test common IDOR-prone endpoints
        endpoints = [
            '/api/user/{id}/',
            '/api/document/{id}/',
            '/api/order/{id}/',
            '/api/invoice/{id}/',
            '/api/message/{id}/',
            '/profile/{id}/',
            '/document/{id}/',
            '/file/{id}/',
            '/download/{id}/',
        ]

        for endpoint_template in endpoints:
            self.log(f"Testing IDOR on {endpoint_template}")

            # Test sequential ID manipulation
            result = self._test_sequential_ids(endpoint_template)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test UUID manipulation (less common but possible)
            result = self._test_uuid_manipulation(endpoint_template)
            if result and result.vulnerable:
                results.append(result)

        # Test parameter-based IDOR
        param_endpoints = [
            ('/api/data/', 'user_id'),
            ('/api/data/', 'document_id'),
            ('/download/', 'file_id'),
        ]

        for endpoint, param in param_endpoints:
            result = self._test_parameter_idor(endpoint, param)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='idor',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No IDOR vulnerabilities detected'
            ))

        return results

    def _test_sequential_ids(self, endpoint_template: str) -> ScanResult:
        """Test if sequential IDs can be manipulated to access other users' data"""

        # Test with different IDs
        test_ids = [1, 2, 100, 999, 1000]
        responses = {}

        for test_id in test_ids:
            endpoint = endpoint_template.replace('{id}', str(test_id))
            response = self.make_request(endpoint)

            if response:
                responses[test_id] = {
                    'status': response.status_code,
                    'length': len(response.text),
                    'content': response.text[:500]
                }

        # Check if multiple different IDs return successful responses
        successful_ids = [
            id for id, resp in responses.items()
            if resp['status'] == 200 and resp['length'] > 100
        ]

        if len(successful_ids) >= 2:
            # Check if responses are different (indicating different objects)
            response_contents = [responses[id]['content'] for id in successful_ids]

            if len(set(response_contents)) > 1:
                # Different responses for different IDs - likely IDOR
                return self.create_result(
                    attack_type='idor',
                    endpoint=endpoint_template,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description=f'IDOR vulnerability: Sequential ID manipulation allows access to other objects',
                    payload=f'Tested IDs: {successful_ids}',
                    evidence=f'Multiple IDs ({successful_ids}) returned different successful responses without authorization',
                    recommendation='Implement proper authorization checks. Verify that the authenticated user has permission to access the requested object. Use indirect references or session-based object mapping.',
                    cwe='CWE-authorization',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None

    def _test_uuid_manipulation(self, endpoint_template: str) -> ScanResult:
        """Test UUID-based endpoints for IDOR"""

        # Common UUID patterns
        test_uuids = [
            '00000000-0000-0000-0000-000000000001',
            '00000000-0000-0000-0000-000000000002',
            'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
            '11111111-1111-1111-1111-111111111111',
        ]

        successful = 0

        for uuid in test_uuids:
            endpoint = endpoint_template.replace('{id}', uuid)
            response = self.make_request(endpoint)

            if response and response.status_code == 200 and len(response.text) > 100:
                successful += 1

        if successful >= 2:
            return self.create_result(
                attack_type='idor',
                endpoint=endpoint_template,
                vulnerable=True,
                severity=Severity.HIGH,
                description='IDOR vulnerability: UUID manipulation allows unauthorized access',
                payload=f'Tested UUIDs: {test_uuids[:2]}',
                evidence=f'{successful} UUID variations returned successful responses',
                recommendation='Even with UUIDs, implement authorization checks. UUIDs provide security through obscurity, not access control.',
                cwe='CWE-639',
                owasp='A01:2021 - Broken Access Control'
            )

        return None

    def _test_parameter_idor(self, endpoint: str, param: str) -> ScanResult:
        """Test IDOR via GET/POST parameters"""

        test_values = [1, 2, 100, 999]
        responses = {}

        for value in test_values:
            # Test as GET parameter
            response = self.make_request(f'{endpoint}?{param}={value}')

            if response and response.status_code == 200:
                responses[value] = {
                    'status': response.status_code,
                    'content': response.text[:500]
                }

        # Check if multiple values return different successful responses
        if len(responses) >= 2:
            contents = [r['content'] for r in responses.values()]

            if len(set(contents)) > 1:
                return self.create_result(
                    attack_type='idor',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description=f'IDOR vulnerability via {param} parameter',
                    payload=f'{endpoint}?{param}=[1,2,100,999]',
                    evidence=f'Parameter manipulation returned {len(responses)} different successful responses',
                    recommendation='Implement authorization checks for all object access. Validate that the user has permission to access objects referenced by parameters.',
                    cwe='CWE-639',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None
