"""
PDF Scanner Utilities
Basic PDF scanning for malicious content
"""

import os
import hashlib
from typing import Dict, List
from pdfminer.high_level import extract_text
from pdfminer.pdfparser import PDFParser
from pdfminer.pdfdocument import PDFDocument
import re


class PDFScanner:
    """Scan PDF files for suspicious content"""

    # Suspicious keywords
    SUSPICIOUS_KEYWORDS = [
        'javascript', 'openaction', 'aa', 'launch', 'submitform',
        'importdata', 'embedfile', 'richmedia', 'objstm'
    ]

    # Suspicious patterns
    SUSPICIOUS_PATTERNS = [
        r'/JavaScript',
        r'/JS',
        r'/AA',
        r'/OpenAction',
        r'/Launch',
        r'/URI',
        r'/SubmitForm',
        r'/ImportData',
        r'/EmbeddedFile',
    ]

    def __init__(self):
        pass

    def scan_pdf(self, pdf_path: str) -> Dict:
        """
        Scan a PDF file for suspicious content
        """
        result = {
            'file_path': pdf_path,
            'file_size': os.path.getsize(pdf_path),
            'md5_hash': self._calculate_md5(pdf_path),
            'sha256_hash': self._calculate_sha256(pdf_path),
            'is_suspicious': False,
            'risk_score': 0,
            'findings': [],
            'error': None
        }

        try:
            # Check file size (large files are suspicious)
            if result['file_size'] > 10 * 1024 * 1024:  # 10 MB
                result['findings'].append('Large file size (> 10MB)')
                result['risk_score'] += 10

            # Extract text content
            text_content = extract_text(pdf_path)
            result['text_content_length'] = len(text_content)

            # Read raw PDF content
            with open(pdf_path, 'rb') as f:
                pdf_content = f.read()
                pdf_str = pdf_content.decode('latin-1', errors='ignore')

            # Check for suspicious keywords
            for keyword in self.SUSPICIOUS_KEYWORDS:
                if keyword.lower() in pdf_str.lower():
                    result['findings'].append(f'Suspicious keyword: {keyword}')
                    result['risk_score'] += 15

            # Check for suspicious patterns
            for pattern in self.SUSPICIOUS_PATTERNS:
                matches = re.findall(pattern, pdf_str, re.IGNORECASE)
                if matches:
                    result['findings'].append(f'Suspicious pattern: {pattern} ({len(matches)} occurrences)')
                    result['risk_score'] += 20

            # Check for embedded files
            if b'/EmbeddedFile' in pdf_content:
                result['findings'].append('Contains embedded files')
                result['risk_score'] += 25

            # Check for JavaScript
            if b'/JavaScript' in pdf_content or b'/JS' in pdf_content:
                result['findings'].append('Contains JavaScript')
                result['risk_score'] += 30

            # Check for auto-action
            if b'/OpenAction' in pdf_content or b'/AA' in pdf_content:
                result['findings'].append('Contains auto-action triggers')
                result['risk_score'] += 30

            # Check for URLs in text
            url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
            urls = re.findall(url_pattern, text_content)
            if urls:
                result['findings'].append(f'Contains {len(urls)} URL(s)')
                result['urls'] = urls
                result['risk_score'] += len(urls) * 5

            # Check metadata
            metadata = self._extract_metadata(pdf_path)
            result['metadata'] = metadata

            # Suspicious producer/creator
            suspicious_tools = ['pdftk', 'ghostscript', 'itext']
            if metadata.get('producer'):
                for tool in suspicious_tools:
                    if tool.lower() in metadata['producer'].lower():
                        result['findings'].append(f'Created with potentially suspicious tool: {tool}')
                        result['risk_score'] += 10

            # Determine if suspicious
            if result['risk_score'] >= 50:
                result['is_suspicious'] = True

            # Clamp risk score
            result['risk_score'] = min(100, result['risk_score'])

        except Exception as e:
            result['error'] = str(e)
            result['risk_score'] = 0

        return result

    def scan_multiple(self, pdf_paths: List[str]) -> List[Dict]:
        """
        Scan multiple PDF files
        """
        results = []

        for pdf_path in pdf_paths:
            if os.path.exists(pdf_path):
                result = self.scan_pdf(pdf_path)
                results.append(result)
            else:
                results.append({
                    'file_path': pdf_path,
                    'error': 'File not found'
                })

        return results

    def _calculate_md5(self, file_path: str) -> str:
        """Calculate MD5 hash of file"""
        hash_md5 = hashlib.md5()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()

    def _calculate_sha256(self, file_path: str) -> str:
        """Calculate SHA256 hash of file"""
        hash_sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()

    def _extract_metadata(self, pdf_path: str) -> Dict:
        """Extract PDF metadata"""
        metadata = {}

        try:
            with open(pdf_path, 'rb') as f:
                parser = PDFParser(f)
                doc = PDFDocument(parser)

                if doc.info:
                    for info in doc.info:
                        for key, value in info.items():
                            if isinstance(value, bytes):
                                value = value.decode('latin-1', errors='ignore')
                            metadata[key] = value

        except Exception as e:
            metadata['error'] = str(e)

        return metadata


def main():
    """Test PDF scanner"""
    scanner = PDFScanner()

    # Test with a sample PDF (you need to provide one)
    test_pdf = 'sample.pdf'

    if os.path.exists(test_pdf):
        result = scanner.scan_pdf(test_pdf)

        print("PDF Scan Results:")
        print(f"  File: {result['file_path']}")
        print(f"  MD5: {result['md5_hash']}")
        print(f"  Risk Score: {result['risk_score']}%")
        print(f"  Suspicious: {result['is_suspicious']}")
        print(f"  Findings: {result['findings']}")
    else:
        print(f"Sample PDF not found at {test_pdf}")


if __name__ == '__main__':
    main()
