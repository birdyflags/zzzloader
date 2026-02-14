"""
Vercel serverless entrypoint. Wraps the Flask app so Vercel can
serve it as a serverless function. The db lands in /tmp since Vercel
has a read-only filesystem everywhere else.

Note: /tmp is ephemeral on Vercel -- it gets wiped between cold starts.
For production you should swap sqlite for a hosted database (Vercel
Postgres, PlanetScale, Supabase, etc). For now this works fine for
testing and low-traffic use.
"""

import os
import sys

# make sure imports resolve from the project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# vercel only lets us write to /tmp
os.environ.setdefault("DB_PATH", "/tmp/keys.db")

from server.app import app

# vercel expects a variable called `app` or a handler function
# flask apps work directly as WSGI handlers with vercel's python runtime
