"""
Screenshot Utilities
Automated browser screenshot capture for suspicious URLs
"""

import os
from datetime import datetime
from typing import Optional
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from webdriver_manager.chrome import ChromeDriverManager


class ScreenshotCapture:
    """Capture screenshots of URLs using Selenium"""

    def __init__(self, screenshot_dir: str = None):
        self.screenshot_dir = screenshot_dir or os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            'data',
            'screenshots'
        )

        # Create directory if it doesn't exist
        os.makedirs(self.screenshot_dir, exist_ok=True)

        # Setup Chrome options
        self.chrome_options = Options()
        self.chrome_options.add_argument('--headless')
        self.chrome_options.add_argument('--no-sandbox')
        self.chrome_options.add_argument('--disable-dev-shm-usage')
        self.chrome_options.add_argument('--disable-gpu')
        self.chrome_options.add_argument('--window-size=1920,1080')

    def capture_screenshot(self, url: str, filename: str = None,
                          timeout: int = 10) -> Optional[str]:
        """
        Capture a screenshot of a URL
        Returns the path to the saved screenshot
        """
        driver = None

        try:
            # Initialize Chrome driver
            service = Service(ChromeDriverManager().install())
            driver = webdriver.Chrome(service=service, options=self.chrome_options)

            # Set timeout
            driver.set_page_load_timeout(timeout)

            # Navigate to URL
            print(f"[*] Capturing screenshot of {url}...")
            driver.get(url)

            # Wait for page to load
            driver.implicitly_wait(3)

            # Generate filename if not provided
            if not filename:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                safe_url = url.replace('http://', '').replace('https://', '').replace('/', '_')[:50]
                filename = f"{safe_url}_{timestamp}.png"

            # Full path
            filepath = os.path.join(self.screenshot_dir, filename)

            # Capture screenshot
            driver.save_screenshot(filepath)

            print(f"[+] Screenshot saved to {filepath}")
            return filepath

        except Exception as e:
            print(f"[-] Error capturing screenshot: {e}")
            return None

        finally:
            if driver:
                driver.quit()

    def capture_multiple(self, urls: list) -> dict:
        """
        Capture screenshots of multiple URLs
        Returns a dictionary of {url: screenshot_path}
        """
        results = {}

        for url in urls:
            screenshot_path = self.capture_screenshot(url)
            results[url] = screenshot_path

        return results


def main():
    """Test screenshot capture"""
    capturer = ScreenshotCapture()

    test_urls = [
        'https://www.google.com',
        'https://www.github.com'
    ]

    results = capturer.capture_multiple(test_urls)

    for url, path in results.items():
        print(f"{url} -> {path}")


if __name__ == '__main__':
    main()
