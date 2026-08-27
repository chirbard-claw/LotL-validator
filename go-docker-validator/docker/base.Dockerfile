# Base image for GTFOBins validator tests
# Pre-installs openssh-server, sudo, and runs apt-get update
# This image is used as the base for all validator tests to avoid repeating
# expensive operations (apt-get update, package installation) for every test.
# Individual tests only install their specific binary.
# Built for linux/amd64 to match the validator's platform requirement.

FROM --platform=linux/amd64 ubuntu:22.04

# Update package lists once
RUN apt-get update -qq

# Install openssh-server and sudo (required for all tests)
RUN DEBIAN_FRONTEND=noninteractive apt-get install -y \
    openssh-server \
    sudo

# Create /run/sshd directory (needed by sshd)
RUN mkdir -p /run/sshd

# Default command: keep container running
CMD ["tail", "-f", "/dev/null"]
