#!/bin/bash

# Start the server in the background
echo "Starting server..."
python3 app.py > server.log 2>&1 &
SERVER_PID=$!

# Wait for server to start (simple sleep)
sleep 2

# Run the CLI
echo "Starting CLI..."
python3 cli.py

# When CLI exits, kill the server
echo "Stopping server..."
kill $SERVER_PID
