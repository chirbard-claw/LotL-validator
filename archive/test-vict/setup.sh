#!/bin/bash
# test-vict/setup.sh - Robust version with proper key installation

set -e

echo "🔧 Setting up vulnerable test container..."

# Create directory for test keys
mkdir -p ~/.ssh/test-vict
chmod 700 ~/.ssh/test-vict

# Generate SSH key pair for testing (if not exists)
if [[ ! -f ~/.ssh/test-vict/id_ed25519 ]]; then
    echo "🔑 Generating SSH key pair..."
    ssh-keygen -t ed25519 -f ~/.ssh/test-vict/id_ed25519 -N "" -C "test-vict-key" -q
    echo "✅ Private key: ~/.ssh/test-vict/id_ed25519"
    echo "✅ Public key: ~/.ssh/test-vict/id_ed25519.pub"
fi

# Read public key content
PUBKEY=$(cat ~/.ssh/test-vict/id_ed25519.pub)

# Build and start container
echo "📦 Building container..."
docker compose build -q

echo "🚀 Starting container..."
docker compose up -d

# Wait for SSH to be ready
echo "⏳ Waiting for SSH to be ready..."
MAX_RETRIES=30
for i in $(seq 1 $MAX_RETRIES); do
    if nc -z localhost 12222 2>/dev/null; then
        echo "✅ Port 12222 is open"
        break
    fi
    if [[ $i -eq $MAX_RETRIES ]]; then
        echo "❌ SSH port never became available"
        docker compose logs victim
        exit 1
    fi
    sleep 1
done

# Give sshd a moment to fully initialize
sleep 2

# Install public key manually (more reliable than ssh-copy-id with custom ports)
echo "🔐 Installing SSH public key into container..."

# Method 1: Use docker exec to inject the key directly
docker exec gtfo-test-vict bash -c "
    mkdir -p /home/alice/.ssh &&
    chmod 700 /home/alice/.ssh &&
    echo '$PUBKEY' >> /home/alice/.ssh/authorized_keys &&
    chmod 600 /home/alice/.ssh/authorized_keys &&
    chown -R alice:alice /home/alice/.ssh
"

# Method 2: Fallback - try ssh-copy-id if docker exec fails
if ! docker exec gtfo-test-vict test -f /home/alice/.ssh/authorized_keys 2>/dev/null; then
    echo "⚠️  Docker exec failed, trying ssh-copy-id fallback..."
    SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -p 12222"
    echo "alice123" | sshpass ssh-copy-id -f -i ~/.ssh/test-vict/id_ed25519.pub $SSH_OPTS alice@localhost 2>/dev/null || true
fi

# Verify key was installed
echo "🔍 Verifying SSH key installation..."
TEST_OUTPUT=$(ssh -i ~/.ssh/test-vict/id_ed25519 \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes \
    -p 12222 alice@localhost "echo 'KEY_AUTH_SUCCESS'" 2>&1)

if echo "$TEST_OUTPUT" | grep -q "KEY_AUTH_SUCCESS"; then
    echo "✅ SSH key authentication working!"
else
    echo "⚠️  Key auth test failed. Output:"
    echo "$TEST_OUTPUT"
    echo ""
    echo "🔧 Troubleshooting tips:"
    echo "   1. Check container logs: docker compose logs victim"
    echo "   2. Verify authorized_keys: docker exec gtfo-test-vict cat /home/alice/.ssh/authorized_keys"
    echo "   3. Check permissions: docker exec gtfo-test-vict ls -la /home/alice/.ssh/"
    echo "   4. Test with password: ssh -p 12222 alice@localhost (password: alice123)"
fi

# Show sudo privileges
echo -e "\n🧪 Testing sudo access..."
ssh -i ~/.ssh/test-vict/id_ed25519 \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -p 12222 alice@localhost "sudo -l" 2>/dev/null || echo "⚠️  sudo -l failed (try password auth)"

echo -e "\n🎉 Setup complete!"
echo "📋 Connect with:"
echo "   ssh -i ~/.ssh/test-vict/id_ed25519 -p 12222 alice@localhost"
echo ""
echo "🎯 Test your auto-exploit:"
echo "   ./autoexploit-attacker -host=localhost -port=12222 -user=alice -key=~/.ssh/test-vict/id_ed25519 -print -debug"