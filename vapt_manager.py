import sys

def clean_url(url):
    url = url.strip().rstrip('/')
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    return url

def main():
    url = input("Enter the target URL: ")
    url = clean_url(url)
    try:
        import requests
        response = requests.get(url, timeout=5)
        if response.ok:
            print(f'Target Verified: {url}')
        else:
            print(f"Error: Unable to reach the target site. Received status code {response.status_code}.")
            sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
# TRIGGER DARK MOON SCAN HERE