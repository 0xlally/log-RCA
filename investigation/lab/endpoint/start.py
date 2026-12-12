import os
from pathlib import Path
import subprocess

password = Path('/run/secrets/ssh_password').read_text().strip()
subprocess.run(['chpasswd'], input='poclogin:' + password + '\n', text=True, check=True)
subprocess.run(['ssh-keygen', '-A'], check=True)
Path('/etc/ssh/sshd_config').write_text('''Port 22
ListenAddress 0.0.0.0
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers poclogin
UsePAM yes
LogLevel VERBOSE
''')
# Preserve authpriv messages from OpenSSH through rsyslog, then collect the actual file.
Path('/etc/rsyslog.conf').write_text('''module(load="imuxsock")
auth,authpriv.* /var/log/auth.log
''')
Path('/var/ossec/etc/ossec.conf').write_text('''<ossec_config>
  <client>
    <server><address>wazuh.manager</address><port>1514</port><protocol>tcp</protocol></server>
    <enrollment><enabled>yes</enabled><manager_address>wazuh.manager</manager_address><agent_name>linux-ssh-poc</agent_name></enrollment>
  </client>
  <localfile><location>/var/log/auth.log</location><log_format>syslog</log_format></localfile>
</ossec_config>
''')
subprocess.run(['rsyslogd'], check=True)
subprocess.run(['/var/ossec/bin/wazuh-control', 'start'], check=True)
os.execv('/usr/sbin/sshd', ['/usr/sbin/sshd', '-D'])
