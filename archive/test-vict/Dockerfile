# test-vict/Dockerfile (updated SSH section)
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    openssh-server \
    sudo \
    vim \
    findutils \
    tcpdump \
    curl \
    wget \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

# Create test user
RUN useradd -m -s /bin/bash -G sudo alice && \
    echo 'alice:alice123' | chpasswd && \
    echo 'alice ALL=(ALL) NOPASSWD: /usr/bin/vim, /usr/bin/find, /usr/sbin/tcpdump' > /etc/sudoers.d/alice && \
    chmod 440 /etc/sudoers.d/alice

# Configure SSH server for key-based auth
RUN sed -i 's/#PubkeyAuthentication yes/PubkeyAuthentication yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PermitRootLogin prohibit-root/PermitRootLogin no/' /etc/ssh/sshd_config && \
    sed -i 's/#AuthorizedKeysFile/AuthorizedKeysFile/' /etc/ssh/sshd_config && \
    echo "AllowUsers alice" >> /etc/ssh/sshd_config

# Create .ssh directory for alice with correct permissions
RUN mkdir -p /home/alice/.ssh && \
    chmod 700 /home/alice/.ssh && \
    chown alice:alice /home/alice/.ssh

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]