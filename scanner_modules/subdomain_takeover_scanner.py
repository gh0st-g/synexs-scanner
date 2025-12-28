"""
Subdomain Takeover Scanner Module
Tests for dangling DNS records and unclaimed cloud resources
"""

from typing import List
import socket
from .scanner_base import BaseScanner, ScanResult, Severity


class SubdomainTakeoverScanner(BaseScanner):
    """Scanner for subdomain takeover vulnerabilities"""

    # Vulnerable CNAME fingerprints
    VULNERABLE_SERVICES = {
        'github.io': 'GitHub Pages',
        'herokuapp.com': 'Heroku',
        'azurewebsites.net': 'Azure',
        'cloudfront.net': 'CloudFront',
        's3.amazonaws.com': 'AWS S3',
        'elasticbeanstalk.com': 'AWS Elastic Beanstalk',
        'pantheonsite.io': 'Pantheon',
        'zendesk.com': 'Zendesk',
        'tumblr.com': 'Tumblr',
        'wordpress.com': 'WordPress.com',
        'ghost.io': 'Ghost',
        'bitbucket.io': 'Bitbucket',
        'surge.sh': 'Surge.sh',
    }

    def scan(self) -> List[ScanResult]:
        """Run subdomain takeover scan"""
        results = []

        # Extract domain from target URL
        from urllib.parse import urlparse
        parsed = urlparse(self.target_url)
        base_domain = parsed.netloc

        # Common subdomain prefixes to test
        subdomains = [
            'www',
            'blog',
            'dev',
            'staging',
            'test',
            'demo',
            'admin',
            'api',
            'docs',
            'support',
        ]

        for subdomain in subdomains:
            full_domain = f'{subdomain}.{base_domain}'
            self.log(f"Testing subdomain: {full_domain}")

            result = self._test_subdomain(full_domain)
            if result and result.vulnerable:
                results.append(result)

        if not results:
            results.append(self.create_result(
                attack_type='subdomain_takeover',
                endpoint=self.target_url,
                vulnerable=False,
                severity=Severity.INFO,
                description='No subdomain takeover vulnerabilities detected'
            ))

        return results

    def _test_subdomain(self, subdomain: str) -> ScanResult:
        """Test if subdomain is vulnerable to takeover"""

        try:
            # Try to resolve the subdomain
            cname = socket.getaddrinfo(subdomain, None, socket.AF_INET)

            # If it resolves, check the response
            response = self.make_request(f'http://{subdomain}')

            if not response:
                return None

            # Check for common takeover indicators in response
            takeover_indicators = [
                'there isn\'t a github pages site here',
                'no such app',
                'project not found',
                'is not configured',
                'repository not found',
                'this domain is not configured',
            ]

            response_lower = response.text.lower()

            for indicator in takeover_indicators:
                if indicator in response_lower:
                    # Check if CNAME points to vulnerable service
                    for service_domain, service_name in self.VULNERABLE_SERVICES.items():
                        try:
                            # This is a simplified check - real implementation would use DNS lookups
                            if service_domain in subdomain or service_domain in response_lower:
                                return self.create_result(
                                    attack_type='subdomain_takeover',
                                    endpoint=f'http://{subdomain}',
                                    vulnerable=True,
                                    severity=Severity.HIGH,
                                    description=f'Potential subdomain takeover via {service_name}',
                                    payload=subdomain,
                                    evidence=f'Dangling DNS record detected: {indicator}',
                                    recommendation=f'Remove dangling DNS CNAME records or claim the {service_name} resource. Regularly audit DNS records.',
                                    cwe='CWE-350',
                                    owasp='A05:2021 - Security Misconfiguration'
                                )
                        except:
                            continue

        except socket.gaierror:
            # Subdomain doesn't resolve - not vulnerable to takeover
            pass
        except Exception as e:
            self.log(f"Error testing subdomain {subdomain}: {e}")

        return None
