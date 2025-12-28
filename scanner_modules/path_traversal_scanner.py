"""
Path Traversal Scanner Module
Distinct from LFI - focuses on file system operations and archive extraction
"""

from typing import List
from .scanner_base import BaseScanner, ScanResult, Severity


class PathTraversalScanner(BaseScanner):
    """Scanner for path traversal vulnerabilities"""

    # Path traversal payloads
    PAYLOADS = [
        "../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\config\\sam",
        "....//....//....//etc/passwd",
        "..;/..;/..;/etc/passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "....\/....\/....\/etc/passwd",
        "..%252f..%252f..%252fetc%252fpasswd",
        "..%c0%af..%c0%af..%c0%afetc%c0%afpasswd",
    ]

    def scan(self) -> List[ScanResult]:
        """Run path traversal scan"""
        results = []

        # Endpoints that commonly handle file operations
        endpoints = [
            ('/download/', 'file'),
            ('/export/', 'path'),
            ('/api/file/', 'filename'),
            ('/static/', 'file'),
            ('/uploads/', 'name'),
        ]

        for endpoint, param in endpoints:
            self.log(f"Testing path traversal on {endpoint}")

            for payload in self.PAYLOADS:
                result = self._test_path_traversal(endpoint, param, payload)
                if result and result.vulnerable:
                    results.append(result)
                    break  # Found vuln, move to next endpoint

        # Test zip slip vulnerability
        result = self._test_zip_slip()
        if result and result.vulnerable:
            results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='path_traversal',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No path traversal vulnerabilities detected'
            ))

        return results

    def _test_path_traversal(self, endpoint: str, param: str, payload: str) -> ScanResult:
        """Test for path traversal vulnerability"""

        test_url = f"{endpoint}?{param}={payload}"
        response = self.make_request(test_url)

        if not response:
            return None

        # Check for indicators of successful traversal
        success_indicators = [
            'root:x:0:0',  # /etc/passwd
            'administrator:',  # Windows SAM
            '[boot loader]',  # Windows boot.ini
            'daemon',  # Unix system files
        ]

        for indicator in success_indicators:
            if indicator.lower() in response.text.lower():
                return self.create_result(
                    attack_type='path_traversal',
                    endpoint=endpoint,
                    vulnerable=True,
                    severity=Severity.HIGH,
                    description='Path traversal allows reading system files',
                    payload=payload,
                    evidence=f'System file content detected: {indicator}',
                    recommendation='Validate and sanitize file paths. Use whitelist of allowed files. Resolve canonical paths and check against allowed base directory.',
                    cwe='CWE-22',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None

    def _test_zip_slip(self) -> ScanResult:
        """Test for zip slip vulnerability in file upload/extraction"""

        upload_endpoints = ['/upload/', '/api/import/', '/api/extract/']

        for endpoint in upload_endpoints:
            # Test if endpoint exists
            response = self.make_request(endpoint)

            if response and response.status_code != 404:
                return self.create_result(
                    attack_type='path_traversal',
                    endpoint=endpoint,
                    vulnerable=False,
                    severity=Severity.INFO,
                    description='File upload endpoint detected - potential zip slip risk',
                    payload='Archive upload endpoint',
                    evidence=f'Endpoint {endpoint} accepts uploads',
                    recommendation='When extracting archives, validate that extracted file paths are within the intended directory. Check for "../" in archive entry names before extraction.',
                    cwe='CWE-22',
                    owasp='A01:2021 - Broken Access Control'
                )

        return None
