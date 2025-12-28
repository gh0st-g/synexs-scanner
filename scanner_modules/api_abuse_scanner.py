"""
API Abuse Scanner Module
Tests for rate limiting, resource exhaustion, and API misuse
"""

from typing import List
import time
from concurrent.futures import ThreadPoolExecutor
from .scanner_base import BaseScanner, ScanResult, Severity


class APIAbuseScanner(BaseScanner):
    """Scanner for API abuse vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run API abuse scan"""
        results = []

        # Test API endpoints
        api_endpoints = [
            '/api/users/',
            '/api/data/',
            '/api/search/',
            '/api/export/',
        ]

        for endpoint in api_endpoints:
            self.log(f"Testing API abuse on {endpoint}")

            # Test 1: Rate limiting
            result = self._test_rate_limiting(endpoint)
            if result and result.vulnerable:
                results.append(result)

            # Test 2: Resource exhaustion
            result = self._test_resource_exhaustion(endpoint)
            if result and result.vulnerable:
                results.append(result)

            # Test 3: Mass assignment
            result = self._test_mass_assignment(endpoint)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='api_abuse',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No API abuse vulnerabilities detected'
            ))

        return results

    def _test_rate_limiting(self, endpoint: str) -> ScanResult:
        """Test if API has rate limiting"""

        # Send burst of requests
        burst_size = 50
        start_time = time.time()
        successful_requests = 0
        rate_limited = False

        for i in range(burst_size):
            response = self.make_request(endpoint)

            if response:
                if response.status_code == 429:  # Too Many Requests
                    rate_limited = True
                    break
                elif response.status_code == 200:
                    successful_requests += 1

        elapsed = time.time() - start_time

        # If we sent 50 requests in quick succession without rate limiting, that's a problem
        if successful_requests >= burst_size * 0.8 and not rate_limited:
            return self.create_result(
                attack_type='api_abuse',
                endpoint=endpoint,
                vulnerable=True,
                severity=Severity.MEDIUM,
                description=f'Missing rate limiting - {successful_requests} requests in {elapsed:.2f}s accepted',
                payload=f'{burst_size} rapid requests',
                evidence=f'Accepted {successful_requests}/{burst_size} requests without rate limiting',
                recommendation='Implement rate limiting on API endpoints. Use techniques like token bucket, sliding window, or fixed window. Return 429 status code when limit exceeded.',
                cwe='CWE-770',
                owasp='A04:2021 - Insecure Design'
            )

        return None

    def _test_resource_exhaustion(self, endpoint: str) -> ScanResult:
        """Test if API allows resource exhaustion via excessive parameters"""

        # Test excessive limit parameter
        test_limits = [999999, 1000000, 9999999]

        for limit in test_limits:
            response = self.make_request(f'{endpoint}?limit={limit}')

            if response and response.status_code == 200:
                # Check if response is unusually large (potential resource exhaustion)
                response_size = len(response.content)

                if response_size > 10 * 1024 * 1024:  # > 10MB
                    return self.create_result(
                        attack_type='api_abuse',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.HIGH,
                        description=f'Resource exhaustion via excessive limit parameter',
                        payload=f'limit={limit}',
                        evidence=f'Response size: {response_size / 1024 / 1024:.2f}MB',
                        recommendation='Implement maximum limits on pagination parameters. Cap at reasonable values (e.g., 100-1000). Validate and sanitize all query parameters.',
                        cwe='CWE-400',
                        owasp='A04:2021 - Insecure Design'
                    )

        # Test excessive page parameter
        response = self.make_request(f'{endpoint}?page=999999')
        if response and response.status_code == 200:
            # Should return empty or error, not process huge page numbers
            if len(response.content) > 1000:
                return self.create_result(
                    attack_type='api_abuse',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.MEDIUM,
                    description='No validation on pagination parameters',
                    payload='page=999999',
                    evidence=f'Accepted invalid page number',
                    recommendation='Validate pagination parameters. Return 400 for out-of-range values.',
                    cwe='CWE-20',
                    owasp='A03:2021 - Injection'
                )

        return None

    def _test_mass_assignment(self, endpoint: str) -> ScanResult:
        """Test for mass assignment vulnerabilities"""

        # Attempt to set privileged fields via API
        privileged_fields = {
            'is_admin': True,
            'role': 'admin',
            'is_superuser': True,
            'permissions': ['admin', 'superuser'],
            'credits': 999999,
            'balance': 1000000,
        }

        response = self.make_request(
            endpoint,
            method='POST',
            data=privileged_fields
        )

        if not response:
            return None

        # Check if request was accepted (should be rejected)
        if response.status_code in [200, 201, 202]:
            # Try to retrieve and verify if fields were set
            get_response = self.make_request(endpoint)

            if get_response and get_response.status_code == 200:
                response_lower = get_response.text.lower()

                # Check if privileged fields appear in response
                dangerous_indicators = [
                    'is_admin',
                    'is_superuser',
                    'role": "admin',
                    'credits": 999999',
                ]

                for indicator in dangerous_indicators:
                    if indicator.lower() in response_lower:
                        return self.create_result(
                            attack_type='api_abuse',
                            endpoint=endpoint,
                            vulnerable=True,
                            severity=Severity.HIGH,
                            description='Mass assignment vulnerability - privileged fields can be set',
                            payload=str(privileged_fields),
                            evidence=f'Privileged field "{indicator}" found in response',
                            recommendation='Implement field whitelisting. Only allow specific fields to be set via API. Use separate endpoints for privileged operations.',
                            cwe='CWE-915',
                            owasp='A01:2021 - Broken Access Control'
                        )

        return None

    def _test_concurrent_abuse(self, endpoint: str) -> ScanResult:
        """Test if concurrent requests can abuse API"""

        def make_concurrent_request():
            return self.make_request(endpoint)

        # Send 20 concurrent requests
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(make_concurrent_request) for _ in range(20)]
            responses = [f.result() for f in futures]

        successful = sum(1 for r in responses if r and r.status_code == 200)

        if successful >= 18:  # 90% success rate with concurrent requests
            return self.create_result(
                attack_type='api_abuse',
                endpoint=endpoint,
                vulnerable=True,
                severity=Severity.MEDIUM,
                description='API handles unlimited concurrent requests',
                payload='20 concurrent requests',
                evidence=f'{successful}/20 concurrent requests succeeded',
                recommendation='Implement concurrency limits per user/IP. Use queueing mechanisms.',
                cwe='CWE-770',
                owasp='A04:2021 - Insecure Design'
            )

        return None
