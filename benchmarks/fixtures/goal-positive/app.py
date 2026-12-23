from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.get("/run")
def run():
    cmd = request.args.get("cmd", "")
    subprocess.run(cmd, shell=True)
    return "done"
