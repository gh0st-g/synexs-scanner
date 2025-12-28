"""
Insecure Deserialization Scanner Module
Tests for deserialization vulnerabilities in Python, Java, and other formats
"""

from typing import List
import base64
from .scanner_base import BaseScanner, ScanResult, Severity


class DeserializationScanner(BaseScanner):
    """Scanner for insecure deserialization vulnerabilities"""

    def scan(self) -> List[ScanResult]:
        """Run deserialization scan"""
        results = []

        # Test endpoints that might deserialize data
        endpoints = [
            '/api/import/',
            '/api/upload/',
            '/api/restore/',
            '/session/',
        ]

        for endpoint in endpoints:
            self.log(f"Testing deserialization on {endpoint}")

            # Test 1: Python pickle deserialization
            result = self._test_pickle_deserialization(endpoint)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 2: YAML deserialization
            result = self._test_yaml_deserialization(endpoint)
            if result and result.vulnerable:
                results.append(result)
                continue

            # Test 3: Java deserialization
            result = self._test_java_deserialization(endpoint)
            if result and result.vulnerable:
                results.append(result)

        # Test cookies for serialized data
        result = self._test_cookie_deserialization()
        if result and result.vulnerable:
            results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='deserialization',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No deserialization vulnerabilities detected'
            ))

        return results

    def _test_pickle_deserialization(self, endpoint: str) -> ScanResult:
        """Test for Python pickle deserialization"""

        # Malicious pickle payload (base64 encoded)
        # This is a safe test payload that would execute code if deserialized
        malicious_pickle = base64.b64encode(
            b"c__builtin__\neval\np0\n(S'print(\"VULN\")'\np1\ntp2\nRp3\n."
        ).decode()

        # Try as POST data
        response = self.make_request(
            endpoint,
            method='POST',
            data={'data': malicious_pickle}
        )

        if response:
            # Check for indicators that pickle was deserialized
            error_indicators = [
                'pickle',
                'unpickle',
                'loads',
                'eval',
                '__reduce__',
            ]

            for indicator in error_indicators:
                if indicator.lower() in response.text.lower():
                    return self.create_result(
                        attack_type='deserialization',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.CRITICAL,
                        description='Insecure Python pickle deserialization detected',
                        payload=malicious_pickle[:100],
                        evidence=f'Pickle-related error: {indicator}',
                        recommendation='Never deserialize untrusted data with pickle. Use safe formats like JSON. If pickle is necessary, use hmac to sign data and validate signatures.',
                        cwe='CWE-502',
                        owasp='A08:2021 - Software and Data Integrity Failures'
                    )

        return None

    def _test_yaml_deserialization(self, endpoint: str) -> ScanResult:
        """Test for YAML deserialization vulnerabilities"""

        # Malicious YAML payload
        malicious_yaml = """
!!python/object/apply:os.system
args: ['echo VULN']
"""

        response = self.make_request(
            endpoint,
            method='POST',
            data={'yaml': malicious_yaml},
            headers={'Content-Type': 'application/x-yaml'}
        )

        if response:
            # Check for YAML deserialization indicators
            yaml_indicators = [
                'yaml',
                'pyyaml',
                'loader',
                'constructor',
            ]

            response_lower = response.text.lower()

            for indicator in yaml_indicators:
                if indicator in response_lower:
                    return self.create_result(
                        attack_type='deserialization',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.CRITICAL,
                        description='Insecure YAML deserialization detected',
                        payload=malicious_yaml[:100],
                        evidence=f'YAML processing detected: {indicator}',
                        recommendation='Use yaml.safe_load() instead of yaml.load(). Never use yaml.unsafe_load() or yaml.UnsafeLoader with untrusted input.',
                        cwe='CWE-502',
                        owasp='A08:2021 - Software and Data Integrity Failures'
                    )

        return None

    def _test_java_deserialization(self, endpoint: str) -> ScanResult:
        """Test for Java deserialization vulnerabilities"""

        # Java serialization magic bytes
        java_magic = base64.b64encode(b'\xac\xed\x00\x05').decode()

        response = self.make_request(
            endpoint,
            method='POST',
            data={'data': java_magic},
            headers={'Content-Type': 'application/x-java-serialized-object'}
        )

        if response:
            # Check for Java deserialization errors
            java_indicators = [
                'java.io.objectinputstream',
                'serializable',
                'classnotfound',
                'invalidclassexception',
            ]

            response_lower = response.text.lower()

            for indicator in java_indicators:
                if indicator in response_lower:
                    return self.create_result(
                        attack_type='deserialization',
                        endpoint=endpoint,
                        vulnerable=True,
                        severity=Severity.CRITICAL,
                        description='Java deserialization endpoint detected',
                        payload='Java serialized object',
                        evidence=f'Java deserialization indicator: {indicator}',
                        recommendation='Avoid deserializing untrusted data. Use JSON or Protocol Buffers. If necessary, implement whitelist-based deserialization filters (ObjectInputFilter).',
                        cwe='CWE-502',
                        owasp='A08:2021 - Software and Data Integrity Failures'
                    )

        return None

    def _test_cookie_deserialization(self) -> ScanResult:
        """Test if session cookies contain serialized data"""

        response = self.make_request('/')

        if not response:
            return None

        # Check cookies for serialized data
        cookies = response.cookies

        for cookie_name, cookie_value in cookies.items():
            # Check for base64-encoded serialized data
            try:
                decoded = base64.b64decode(cookie_value)

                # Check for pickle magic bytes
                if decoded.startswith(b'\x80\x03') or decoded.startswith(b'\x80\x04'):
                    return self.create_result(
                        attack_type='deserialization',
                        endpoint='/',
                        vulnerable=True,
                        severity=Severity.HIGH,
                        description=f'Session cookie "{cookie_name}" contains pickled data',
                        payload=cookie_value[:50],
                        evidence='Pickle magic bytes detected in cookie',
                        recommendation='Do not store serialized objects in cookies. Use signed session tokens (JWT) or server-side sessions.',
                        cwe='CWE-502',
                        owasp='A08:2021 - Software and Data Integrity Failures'
                    )

                # Check for Java serialization
                if decoded.startswith(b'\xac\xed\x00\x05'):
                    return self.create_result(
                        attack_type='deserialization',
                        endpoint='/',
                        vulnerable=True,
                        severity=Severity.HIGH,
                        description=f'Cookie "{cookie_name}" contains Java serialized object',
                        payload=cookie_value[:50],
                        evidence='Java serialization magic bytes in cookie',
                        recommendation='Avoid serializing objects in cookies. Use stateless authentication tokens.',
                        cwe='CWE-502',
                        owasp='A08:2021 - Software and Data Integrity Failures'
                    )

            except:
                continue

        return None
