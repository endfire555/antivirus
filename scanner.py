import os
import hashlib
import requests
import time

API_KEY = "29f6492c3d2aaa66b0002b7d0bef67e4f68ead16f2195e0a93df46873885cee0"

folder = r"YOUR_FILE_PATH"

def get_hash(path):
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


def check_file(file_path):
    try:
        file_hash = get_hash(file_path)

        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": API_KEY}

        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]

            print("\nFile:", file_path)
            print("Malicious:", stats["malicious"])
            print("Suspicious:", stats["suspicious"])

        else:
            upload_file(file_path)

    except Exception as e:
        print("Skipped:", file_path)


def upload_file(file_path):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": API_KEY}

    with open(file_path, "rb") as f:
        files = {"file": (file_path, f)}
        response = requests.post(url, headers=headers, files=files)

    print("Uploaded for scanning:", file_path)

for root, dirs, files in os.walk(folder):
    for file in files:
        path = os.path.join(root, file)
        check_file(path)
        time.sleep(16)