# Windows PowerShell: start the backend, then open frontend\index.html in a browser
cd "$PSScriptRoot\backend"
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --port 8000 --reload
