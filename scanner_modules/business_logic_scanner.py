"""
Business Logic Scanner Module
Tests for business logic flaws and workflow bypasses
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class BusinessLogicScanner(BaseScanner):
    """Scanner for business logic vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run business logic scan"""
        results = []

        # Test various business logic flaws
        result = self._test_price_manipulation()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_negative_quantities()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_workflow_bypass()
        if result and result.vulnerable:
            results.append(result)

        result = self._test_coupon_abuse()
        if result and result.vulnerable:
            results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='business_logic',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No business logic vulnerabilities detected'
            ))

        return results

    def _test_price_manipulation(self) -> ScanResult:
        """Test if prices can be manipulated in checkout"""

        endpoints = ['/api/checkout/', '/api/cart/', '/api/order/']

        for endpoint in endpoints:
            # Try to submit order with manipulated price
            response = self.make_request(
                endpoint,
                method='POST',
                data={
                    'item_id': '1',
                    'quantity': '1',
                    'price': '0.01',  # Manipulated price
                    'total': '0.01'
                }
            )

            if response and response.status_code in [200, 201, 202]:
                # Check if order was accepted with manipulated price
                return self.create_result(
                    attack_type='business_logic',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.CRITICAL,
                    description='Price manipulation accepted in checkout',
                    payload='price=0.01 (manipulated)',
                    evidence='Order accepted with client-side price',
                    recommendation='Never trust client-supplied prices. Calculate totals server-side. Validate all financial calculations.',
                    cwe='CWE-840',
                    owasp='A04:2021 - Insecure Design'
                )

        return None

    def _test_negative_quantities(self) -> ScanResult:
        """Test if negative quantities are accepted"""

        endpoints = ['/api/cart/', '/api/purchase/', '/api/transfer/']

        for endpoint in endpoints:
            response = self.make_request(
                endpoint,
                method='POST',
                data={
                    'item_id': '1',
                    'quantity': '-1',
                    'amount': '-100'
                }
            )

            if response and response.status_code in [200, 201, 202]:
                return self.create_result(
                    attack_type='business_logic',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description='Negative quantities/amounts accepted',
                    payload='quantity=-1, amount=-100',
                    evidence='Negative values accepted (potential credit generation)',
                    recommendation='Validate all numeric inputs are within expected range. Reject negative quantities/amounts where inappropriate.',
                    cwe='CWE-840',
                    owasp='A04:2021 - Insecure Design'
                )

        return None

    def _test_workflow_bypass(self) -> ScanResult:
        """Test if workflow steps can be bypassed"""

        # Try to access checkout without adding items to cart
        response = self.make_request('/api/checkout/', method='POST')

        if response and response.status_code in [200, 201, 202]:
            return self.create_result(
                attack_type='business_logic',
                endpoint='/api/checkout/',
                vulnerable=True,
                severity=Severity.MEDIUM,
                description='Workflow bypass - checkout without cart',
                payload='Direct checkout without cart items',
                evidence='Checkout succeeded without proper workflow',
                recommendation='Enforce proper workflow order. Validate state transitions. Require prerequisites before allowing operations.',
                cwe='CWE-840',
                owasp='A04:2021 - Insecure Design'
            )

        return None

    def _test_coupon_abuse(self) -> ScanResult:
        """Test if coupons can be reused multiple times"""

        endpoint = '/api/apply-coupon/'

        # Try to apply same coupon multiple times
        for i in range(3):
            response = self.make_request(
                endpoint,
                method='POST',
                data={'code': 'DISCOUNT10'}
            )

            if response and response.status_code in [200, 201]:
                if i > 0:  # Second or third use succeeded
                    return self.create_result(
                        attack_type='business_logic',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.MEDIUM,
                        description='Coupon can be reused multiple times',
                        payload='code=DISCOUNT10 (reused)',
                        evidence=f'Coupon applied {i+1} times successfully',
                        recommendation='Track coupon usage. Enforce one-time use limits. Validate coupon state before applying.',
                        cwe='CWE-840',
                        owasp='A04:2021 - Insecure Design'
                    )

        return None
