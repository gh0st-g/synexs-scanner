"""
Race Condition Scanner Module
Tests for TOCTOU and parallel request vulnerabilities
"""

from typing import List
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
from .scanner_base import BaseScanner, ScanResult, Severity


class RaceConditionScanner(BaseScanner):
    """Scanner for race condition vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run race condition scan"""
        results = []

        # Endpoints vulnerable to race conditions
        endpoints = [
            ('/api/purchase/', 'POST', {'item_id': '1', 'quantity': '1'}),
            ('/api/transfer/', 'POST', {'amount': '100', 'to': 'user2'}),
            ('/api/redeem/', 'POST', {'code': 'PROMO100'}),
            ('/api/vote/', 'POST', {'option_id': '1'}),
        ]

        for endpoint, method, data in endpoints:
            self.log(f"Testing race condition on {endpoint}")

            result = self._test_parallel_requests(endpoint, method, data)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='race_condition',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No race condition vulnerabilities detected'
            ))

        return results

    def _test_parallel_requests(self, endpoint: str, method: str, data: dict) -> ScanResult:
        """Test if parallel requests can exploit race conditions"""

        def make_parallel_request():
            return self.make_request(endpoint, method=method, data=data)

        # Send 50 parallel requests simultaneously
        num_requests = 50
        start_time = time.time()

        with ThreadPoolExecutor(max_workers=num_requests) as executor:
            futures = [executor.submit(make_parallel_request) for _ in range(num_requests)]
            responses = [f.result() for f in as_completed(futures)]

        elapsed = time.time() - start_time

        # Count successful responses
        successful = sum(1 for r in responses if r and r.status_code in [200, 201, 202])

        # If too many requests succeeded (should have race condition protection)
        if successful > num_requests * 0.5:  # More than 50% succeeded
            return self.create_result(
                attack_type='race_condition',
                endpoint=endpoint,
                vulnerable=True,
                severity=Severity.HIGH,
                description=f'Race condition vulnerability - {successful}/{num_requests} parallel requests succeeded',
                payload=f'{num_requests} parallel {method} requests',
                evidence=f'{successful} requests succeeded in {elapsed:.2f}s (potential double-spend/multi-use)',
                recommendation='Implement proper locking mechanisms (database transactions, distributed locks). Use atomic operations. Implement idempotency keys for critical operations.',
                cwe='CWE-362',
                owasp='A04:2021 - Insecure Design'
            )

        return None
