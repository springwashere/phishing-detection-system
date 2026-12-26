import os
import shutil
import zipfile

def zip_dir(dir_path, zip_path):
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        for root, dirs, files in os.walk(dir_path):
            # Exclude __pycache__ and .DS_Store
            dirs[:] = [d for d in dirs if d not in ('__pycache__', '.DS_Store')]
            for file in files:
                if file == '.DS_Store':
                    continue
                file_path = os.path.join(root, file)
                # Build archive structure accurately based on relative path
                arcname = os.path.relpath(file_path, dir_path)
                zipf.write(file_path, arcname)

def main():
    dist_dir = os.path.join('extension', 'dist')
    os.makedirs(dist_dir, exist_ok=True)
    
    # Zip Chrome
    chrome_path = os.path.join('extension', 'chrome')
    if os.path.exists(chrome_path):
        print("Building Chrome extension ZIP...")
        zip_dir(chrome_path, os.path.join(dist_dir, 'phishguard-chrome.zip'))
        print("Done: extension/dist/phishguard-chrome.zip")
    
    # Zip Firefox
    firefox_path = os.path.join('extension', 'firefox')
    if os.path.exists(firefox_path):
        print("Building Firefox extension ZIP...")
        zip_dir(firefox_path, os.path.join(dist_dir, 'phishguard-firefox.zip'))
        print("Done: extension/dist/phishguard-firefox.zip")

if __name__ == "__main__":
    main()
