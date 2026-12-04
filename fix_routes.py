import re

with open('scanner/platform/api/api.py', 'r') as f:
    content = f.read()

# Find the create_app function start
start = content.find('def create_app(')
# In the create_app function, replace all '/api/' with '/' in route definitions
# But only for FastAPI route decorators like @app.get, @app.post, etc.

lines = content.split('\n')
in_create_app = False
for i, line in enumerate(lines):
    if 'def create_app(' in line:
        in_create_app = True
    if in_create_app:
        # Replace route decorator paths
        line = line.replace('@app.get("/api/', '@app.get("/')
        line = line.replace('@app.post("/api/', '@app.post("/')
        line = line.replace('@app.put("/api/', '@app.put("/')
        line = line.replace('@app.delete("/api/', '@app.delete("/')
        line = line.replace('@app.patch("/api/', '@app.patch("/')
        lines[i] = line

with open('scanner/platform/api/api.py', 'w') as f:
    f.write('\n'.join(lines))

print('Done')