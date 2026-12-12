FROM ubuntu:24.04
ARG WAZUH_VERSION=4.14.5-1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::Retries=5 update && apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl openssh-server openssh-client sshpass rsyslog python3 lsb-release procps
RUN curl --retry 5 --retry-delay 2 -fsSLo /tmp/agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_VERSION}_amd64.deb \
    && dpkg -i /tmp/agent.deb && rm /tmp/agent.deb \
    && useradd -m -s /bin/bash poclogin \
    && mkdir -p /run/sshd /var/log && touch /var/log/auth.log
COPY start.py /opt/start.py
ENTRYPOINT ["python3", "/opt/start.py"]
