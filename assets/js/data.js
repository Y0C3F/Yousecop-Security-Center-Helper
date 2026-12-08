/* Yousecop Security Center Helper - Incident Response & Cloud Security datasets (extracted from YouSecOps) */
(function () {
const C = { red: '#f43f5e', orange: '#fb923c', purple: '#a78bfa', blue: '#38bdf8', accent: '#22d3ee' };
function daysAgo(n) {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return d.toISOString().slice(0, 10);
}

function getCutoff(filter) {
  const d = new Date();
  if (filter === '24h') d.setDate(d.getDate() - 1);
  else if (filter === '7d') d.setDate(d.getDate() - 7);
  else if (filter === '30d') d.setDate(d.getDate() - 30);
  else if (filter === '90d') d.setDate(d.getDate() - 90);
  else return '2000-01-01';
  return d.toISOString().slice(0, 10);
}

// 13 detailed incidents/alerts with verified external references
const ALERTS_DATA = [
  { id:'CISA-AA26-143A', title:'Critical Privilege Escalation in Windows CLFS (CVE-2026-3981)', src:'CISA', sev:'critical', date:daysAgo(0), desc:'CISA Emergency Directive ED-26-03: unpatched Windows Common Log File System (CLFS) driver zero-day vulnerability actively exploited in the wild. Attacker gains SYSTEM privileges. Recommend immediate patching.', ref:'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  { id:'HIVEPRO-2026-18', title:'APT28 Phishing Campaign Against European Ministries', src:'HivePro', sev:'critical', date:daysAgo(1), desc:'Threat intelligence reports identify targeted spear-phishing utilizing HTML smuggling and malicious PDF attachments mapping back to Fancy Bear (APT28). Recommend checking mail security gateway rules.', ref:'https://www.hivepro.com/threat-advisory' },
  { id:'ERMES-2026-12', title:'Supply Chain Compromise via Typosquatted NPM Packages', src:'Ermes', sev:'critical', date:daysAgo(3), desc:'Browser and endpoint security alerts regarding compromised NPM modules containing obfuscated telemetry code exfiltrating AWS environment secrets.', ref:'https://www.ermes.company/live' },
  { id:'COFENSE-2026-09', title:'Akira Ransomware Targeting SLTT Local Governments', src:'Cofense', sev:'high', date:daysAgo(5), desc:'Phishing and threat intelligence alert: Increased targeting of municipal backup directories and unpatched Cisco VPN tunnels (CVE-2023-20269) by Akira affiliates.', ref:'https://cofense.com/about/news' },
  { id:'CISA-PIN-2026-07', title:'Deepfake Audio Spoofing Used in BEC Campaigns', src:'CISA', sev:'high', date:daysAgo(6), desc:'CISA Private Industry Notification: Cyber actors utilizing AI voice cloning tools to impersonate executive leaders during voice authorization calls, bypassing dual-custody wire limits.', ref:'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  { id:'HIVEPRO-2026-11', title:'Midnight Blizzard Exploits WinRAR vulnerability (CVE-2025-8834)', src:'HivePro', sev:'critical', date:daysAgo(12), desc:'EU diplomatic networks probed. SVR cyber threat actor utilizing custom exploits targeting unpatched WinRAR clients to gain execution context on local workstations.', ref:'https://www.hivepro.com/threat-advisory' },
  { id:'ERMES-2026-14', title:'LockBit 4.0 Resurgence with New Command Infrastructure', src:'Ermes', sev:'high', date:daysAgo(21), desc:'Ermes intelligence alerts: LockBit rebranding efforts. New Rust-based encrypter payloads deployed targeting municipal healthcare facilities.', ref:'https://www.ermes.company/live' },
  { id:'COFENSE-2026-09-RCE', title:'RCE Exploits Observed in Apache Struts 6 (CVE-2026-0812)', src:'Cofense', sev:'critical', date:daysAgo(25), desc:'Emergency advisory concerning OGNL injection vector in Apache Struts application instances. Phishing activities identified delivering Struts payload references.', ref:'https://cofense.com/about/news' },
  { id:'CISA-2026-031', title:'Volt Typhoon Pre-positioning in Critical Infrastructure', src:'CISA', sev:'critical', date:daysAgo(28), desc:'Joint advisory warning of Chinese state-sponsored hackers hiding in US/EU utility administration servers. Living-off-the-land techniques bypass standard EDR monitors.', ref:'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  { id:'CISA-2026-008', title:'Cisco IOS XE Critical Authentication Bypass (CVE-2026-1203)', src:'CISA', sev:'critical', date:daysAgo(38), desc:'Unauthenticated command injection on Cisco router administration portals. Thousands of devices probed within hours of disclosure.', ref:'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  { id:'HIVEPRO-2026-04', title:'Clop Ransomware Exploits Cleo Transfer Platform', src:'HivePro', sev:'high', date:daysAgo(52), desc:'Zero-day exploit chain on Cleo Harmony file transfer software enables remote data exfiltration. Healthcare patient registers compromised.', ref:'https://www.hivepro.com/threat-advisory' },
  { id:'COFENSE-2026-03', title:'DPRK IT Workers Posing as European Freelancers', src:'Cofense', sev:'high', date:daysAgo(68), desc:'Cofense Phishing intelligence: North Korean agents using AI-modified video feeds to pass identity verification on contractor hiring sites, committing IP theft.', ref:'https://cofense.com/about/news' },
  { id:'ERMES-2026-03', title:'FortiOS Heap Overflow in SSL-VPN (CVE-2026-0099)', src:'Ermes', sev:'critical', date:daysAgo(81), desc:'Heap corruption enabling remote system control without authentication. Mandatory upgrade ordered for browser security and gateways.', ref:'https://www.ermes.company/live' }
];

const PLAYBOOKS = [
  { title:'Ransomware Response Playbook', steps:15, sev:'critical', color:C.red, desc:'Complete containment-to-recovery workflow for ransomware incidents.',
    actions:['Activate incident response team and legal counsel immediately.','Isolate infected VLANs and network switches (Do NOT power off systems to preserve RAM).','Capture memory dump using winpmem or LiME.','Identify patient zero and compromise timeline logs.','Analyze volume shadow copies and system backups validity.','Notify CISO, management, cyber insurers, and authorities (within 72h).','Verify decryption availability on NoMoreRansom portal.','Engage external containment consultants if required.','Initiate system rebuilding from verified offline clean backups.','Enforce global password resets across Active Directory.','Scan systems for persistent backdoor accounts or implants.','Submit indicators to sharing feeds (CISA/MISP).','Draft data breach statement if PII/GDPR impacted.','Perform lessons learned and playbook updates.','Harden network ACLs and update EDR heuristics configurations.'] },
  { title:'Phishing Triage Playbook', steps:12, sev:'high', color:C.orange, desc:'End-to-end email threat investigation, payload detonation, and mitigation.',
    actions:['Receive report or alert regarding suspicious email.','Locate and quarantine message across all user mailboxes.','Analyze headers (DKIM, SPF, DMARC alignment, sending MTA).','Detonate attachment or URL in sandboxed environment.','Cross-reference URL/Hash in threat reputation databases (VirusTotal).','Identify target users who clicked links or downloaded payloads.','Revoke sessions and enforce MFA reset for affected accounts.','Block sender domains, bad mail IPs, and DNS hosts at firewall.','Draft user alert warning employees of active campaign vectors.','Check mail servers for forward rules matching the threat criteria.','Update SPAM filter heuristics with specific email criteria.','Document findings and close ticket indicators.'] },
  { title:'Business Email Compromise (BEC) Playbook', steps:12, sev:'high', color:C.orange, desc:'Triage, session revocation, and financial tracking for compromised executive mailboxes.',
    actions:['Identify compromised mailbox and verify unauthorized login locations.','Revoke all active sessions and OAuth grant permissions for the user account.','Enforce password reset and confirm multi-factor authentication (MFA) parameters.','Inspect mailbox mail forwarding rules and mailbox delegation settings.','Review recent outgoing messages to trace fraud or payment redirect instructions.','Liaise with financial/accounting department to identify unauthorized invoice transfers.','Request recipient banks to freeze fraudulent transfers immediately.','Audit internal mail server logs for similar inbound threat indicators.','Notify legal department, executive leaders, and cyber insurance brokers.','Draft notification emails for vendors who may have received fraudulent messages.','Harden SPF/DKIM policies and mail transport rules to prevent email spoofing.','Conduct security awareness training refreshers for affected finance teams.'] },
  { title:'SQL Injection Data Exfiltration Playbook', steps:14, sev:'critical', color:C.red, desc:'Detect, block, and analyze SQL injection attacks targeting backend databases.',
    actions:['Identify alert signaling SQLi pattern detection or sudden massive DB egress.','Inspect web server request logs to extract malicious payload queries and target URL.','Temporarily disable affected web endpoint or apply immediate WAF block rules.','Analyze target database logs to verify if data exfiltration was successful.','Assess the classification and sensitivity of exfiltrated records (PII, credentials).','Isolate compromised application server from the primary database cluster.','Scan DB instances for unauthorized admin accounts or persistence triggers.','Remediate vulnerable SQL code by implementing parameterized queries/prepared statements.','Notify legal, PR, and compliance departments regarding potential data loss.','Prepare regulatory notifications (GDPR, HIPAA, DORA) if personal data is breached.','Run vulnerability scanner on all connected public-facing web applications.','Restore database integrity from a clean, verified backup if modified.','Conduct post-mortem review and document indicators for firewall blocklists.','Harden web server operating systems and database privilege limits.'] },
  { title:'Cryptojacking & Unauthorized Coinminers Playbook', steps:11, sev:'medium', color:C.purple, desc:'Detect, terminate, and secure resources hijacked for cryptocurrency mining.',
    actions:['Identify CPU/GPU spike alerts on application nodes or cloud containers.','Inspect active processes to locate unauthorized binary executables (xmrig, etc.).','Terminate unauthorized coinminer processes and delete payload binaries.','Identify entry vector (e.g., exposed API, unpatched vulnerability, weak SSH pass).','Revoke credentials for compromised server nodes and service accounts.','Audit host Cron jobs, systemd services, and startup items for persistence.','Add miner pool server domains/IPs to network firewall blocklists.','Patch the vulnerability used for initial entry (e.g., Kubernetes dashboard bypass).','Harden resource quota profiles on container hosts to prevent starvation.','Conduct system integrity scans on adjacent network instances.','Close incident ticket and update security configuration baselines.'] },
  { title:'Active Directory Kerberoasting Response Playbook', steps:13, sev:'high', color:C.orange, desc:'Respond to Kerberos ticket requests targeting service account hashes.',
    actions:['Identify security event logs indicating bulk TGS-REQ requests (Event ID 4769).','Identify requesting account IP and verify if it represents normal user activity.','Disable compromised user account or force immediate password change.','Identify service accounts targeted in the Kerberoasting request list.','Force password updates for targeted service accounts using strong, complex credentials.','Enforce Kerberos AES encryption standard, disabling RC4 encryption fallback.','Audit Active Directory Delegation permissions for SPN configurations.','Review host access logs to check for unauthorized access on domain controllers.','Verify if requesting host EDR logs show indicators of credential dumping.','Implement group policy restrictions limiting service account usage to specific servers.','Harden domain controllers with Active Directory tiering models.','Configure honeypot accounts (honey SPNs) to trigger alarms for Kerberoasting activity.','Review findings, update detection heuristics, and close case tickets.'] },
  { title:'Session Hijacking / Token Theft Playbook', steps:12, sev:'high', color:C.orange, desc:'Remediate hijacked web sessions and stolen cloud authentication tokens.',
    actions:['Analyze alerts indicating concurrent logins or anomalous travel velocities.','Identify target application or cloud workspace user account.','Revoke all active sessions, refresh tokens, and cookies for the user.','Enforce a password reset and re-register MFA security keys.','Inspect endpoint logs for token-stealing malware or reverse-proxy patterns.','Review user activity logs during the anomalous session window to map actions.','Identify entry vector (e.g. infostealer malware, adversary-in-the-middle phishing).','Run comprehensive antivirus scan on the user\'s primary workstation.','Enforce conditional access policies requiring managed compliant device logs.','Audit target workspace logs for any unauthorized configuration changes or file downloads.','Conduct post-mortem review and update session lifetime settings.','Close incident and update EDR/Workspace security configurations.'] },
  { title:'API Endpoint Abuse & Credential Stuffing Playbook', steps:11, sev:'high', color:C.orange, desc:'Triage, rate-limit, and block automated credential stuffing attacks against APIs.',
    actions:['Detect high-frequency failed login alerts targeting public API endpoints.','Identify attacker source IPs, user-agent strings, and request patterns.','Implement dynamic rate limiting or block attacker IPs at WAF/CDN level.','Verify if any login attempts were successful (response length, response code).','Notify users whose credentials may have been successfully validated.','Force password resets and expire sessions for successfully targeted accounts.','Implement captcha controls or multi-factor challenges on auth endpoints.','Analyze credentials used in the attack to check for known breach lists.','Harden endpoint routing to mask account enumeration indicators.','Provide threat sharing details to security partners and ISPs.','Document API telemetry details and update incident response playbook.'] },
  { title:'Insider Data Exfiltration / IP Theft Playbook', steps:15, sev:'high', color:C.orange, desc:'Investigate and mitigate data exfiltration executed by internal staff.',
    actions:['Detect alerts for massive file downloads, USB transfers, or cloud uploads.','Verify employee identity and check active data access authorizations.','Isolate target workstation from network to prevent further data movement.','Capture full disk image and RAM dump of the suspect\'s computer.','Acquire corporate network logs (proxy, email, VPN) for the target timeframe.','Identify exfiltrated files, file categories, and destination addresses.','Review employee badge swipe history and remote access logs.','Liaise with HR, legal, and department managers to align on response protocols.','Disable corporate accounts, email, VPN, and badge access immediately.','Conduct physical retrieval of corporate devices and assets.','Draft legal/forensics evidence package for potential litigation.','Notify regulatory authorities if exfiltrated files contain PII/GDPR data.','Conduct exit interview or investigation meeting alongside HR reps.','Perform lessons learned to refine data loss prevention (DLP) rules.','Close incident file and store evidence securely.'] },
  { title:'Supply Chain / Third-Party Vendor Breach Playbook', steps:14, sev:'critical', color:C.red, desc:'Mitigate threats originating from compromised third-party software or integrations.',
    actions:['Receive notice or identify signs of a third-party vendor system breach.','Identify all connections, API tokens, and integrations shared with the vendor.','Immediately revoke API tokens, SSO permissions, and network access for the vendor.','Isolate internal systems that host or interface with the vendor\'s software.','Analyze internal logs to verify if malicious activity originated from the vendor connection.','Engage the vendor\'s security team to obtain IOCs and details of the breach.','Scan internal hosts for specific IOCs (hashes, domains, IPs, compromised binaries).','Conduct full security review of all shared data stores and database permissions.','Notify management, legal counsel, and regulatory compliance authorities if needed.','Prepare business continuity plans if vendor services are offline long-term.','Implement compensating controls for system inputs historically handled by the vendor.','Obtain formal remediation clearance from vendor security team before restoring connections.','Conduct post-mortem and update vendor risk assessment matrices.','Close incident ticket and document lessons learned.'] },
  { title:'DDoS Attack (HTTP/Syn Flood) Mitigation Playbook', steps:10, sev:'high', color:C.orange, desc:'Analyze and mitigate Distributed Denial of Service attacks targeting services.',
    actions:['Identify server downtime, bandwidth saturation, or high latency alerts.','Analyze incoming packet captures to identify DDoS attack type (SYN, HTTP, UDP).','Engage ISP or cloud DDoS protection provider to apply scrubbing controls.','Apply rate limiting, geo-blocking, and custom WAF rules to filter bad traffic.','Scale up backend resource availability to handle traffic volume if possible.','Monitor DNS health and shift traffic to alternative CDN/Edge endpoints.','Analyze application logs to distinguish legitimate users from botnet nodes.','Liaise with PR department to draft customer status notifications.','Coordinate with network teams to monitor traffic recovery patterns.','Close ticket, document peak bandwidth/RPS metrics, and update WAF rules.'] },
  { title:'Ransomware and Double-Extortion Recovery Playbook', steps:16, sev:'critical', color:C.red, desc:'Verify backups, execute containment, and coordinate safe data restoration.',
    actions:['Declare critical incident status and convene executive incident response board.','Identify all systems impacted by file encryption and data exfiltration claims.','Isolate network boundaries and prevent further movement of the ransomware.','Determine ransom payment strategy in coordination with legal, IR partners, and insurers.','Locate and audit offline/immutable backup records for integrity.','Conduct malware analysis on binary payloads to identify specific variants.','Verify if decryptors are available from official security researchers.','Validate that backup storage systems are completely clean of malware presence.','Rebuild domain controllers and core identity infrastructure from clean backups.','Restore application servers, databases, and client devices sequentially.','Enforce MFA across all restored networks and implement strict credential policies.','Perform full antivirus and endpoint agent sweeps across all restored nodes.','Draft notification statements for regulators, customers, and employees.','Prepare detailed financial cost report of downtime and restoration actions.','Conduct lessons learned workshops and update GRC threat control registers.','Harden network zoning policies and EDR configuration profiles.'] },
  { title:'Wiper Malware Response Playbook', steps:15, sev:'critical', color:C.red, desc:'Respond to destructive malware campaigns targeting critical systems.',
    actions:['Identify alarms indicating widespread disk partition destruction or host death.','Immediately shut down network switches to isolate unaffected subnets.','Verify which systems are actively destroyed and which are running normally.','Analyze master boot record (MBR) alerts to identify specific wiper signature.','Preserve RAM on uninfected but exposed systems to scan for payload binaries.','Isolate backup systems and verify they have not been accessed by the malware.','Identify the initial delivery mechanism (e.g., software update, compromised domain).','Rebuild core network directory and routing infrastructure from clean media.','Deploy endpoint defense agents in blocking mode before restoring systems.','Restore clean images and database records from verified offline backups.','Harden OS security configurations (credential guard, local admin limits).','Submit samples to threat intelligence communities and relevant authorities.','Draft emergency operational update letters for executive directors.','Complete post-incident analysis and update threat detection playbooks.','Improve network segmentation to restrict domain-wide execution rights.'] },
  { title:'Rogue Wireless Access Point Playbook', steps:11, sev:'medium', color:C.purple, desc:'Locate, disable, and investigate rogue wireless access points.',
    actions:['Analyze wireless IDS/IPS alarms indicating unauthorized AP beacons.','Verify SSID name, MAC address, and signal strength metrics.','Use signal tracking tools to physically locate rogue AP device.','Disconnect rogue AP from wired network port immediately.','Identify the network switch port connected to the rogue AP device.','Audit connection logs of the rogue AP to identify affected clients.','Revoke credentials for all users who connected to the rogue AP.','Scan affected clients for malware or credentials exfiltrated during connection.','Reinforce physical security policies in offices and server closets.','Document findings, including rogue device specifications and MAC details.','Update wireless IDS signatures and close incident record.'] },
  { title:'Cloud S3 Bucket Exposure Playbook', steps:10, sev:'high', color:C.orange, desc:'Remediate and investigate publicly exposed cloud storage buckets.',
    actions:['Identify notifications or alerts regarding publicly readable cloud storage buckets.','Modify bucket permissions to private configuration immediately.','Analyze bucket access logs (CloudTrail, S3 Server logs) for download actions.','Identify files accessed or exfiltrated during the exposure window.','Verify presence of sensitive data (PII, credentials, proprietary code).','Identify the user account and action that caused the public exposure.','Revoke access keys for the account that applied the misconfiguration.','Notify legal, compliance, and PR departments if sensitive data was leaked.','Implement infrastructure-as-code policies preventing public bucket creation.','Document findings, verify bucket compliance, and close ticket.'] },
  { title:'Git Repository Secret Leakage Playbook', steps:12, sev:'high', color:C.orange, desc:'Revoke, rotate, and audit leaked credentials in Git repositories.',
    actions:['Analyze alerts indicating exposed API keys, certificates, or passwords in Git.','Identify the leaked credentials, targeted systems, and commit author.','Immediately invalidate/revoke the leaked API keys or credentials globally.','Rotate the credentials across all affected systems and verify functionality.','Audit logs of targeted systems to check for unauthorized access during leak window.','Remove the secret from Git history using tools like Git-filter-repo.','Inspect repository history to confirm the secret is completely erased.','Install pre-commit secret scanning hooks for developer workstations.','Educate developers on secure vault usage and secret storage rules.','Audit adjacent repositories for similar secret leak patterns.','Document incident details and log rotated assets.','Close incident ticket and update security guidelines.'] },
  { title:'ARP Poisoning / MitM Attack Playbook', steps:11, sev:'high', color:C.orange, desc:'Detect and mitigate local network Man-in-the-Middle spoofing.',
    actions:['Identify IDS alarms indicating duplicate MAC addresses or ARP spoofing.','Analyze network captures to identify attacker IP and target nodes.','Isolate the attacker switch port or disable the attacker\'s wireless access.','Configure dynamic ARP inspection (DAI) on local switches.','Verify client machines for malicious certificate installs or token leaks.','Flush ARP cache tables on affected client workstations.','Scan attacker device to identify purpose of network interception.','Update network switch port security configurations (MAC limits).','Review network logs for exfiltrated traffic destinations.','Draft incident report and close ticket indicators.','Conduct lessons learned for local network access policies.'] },
  { title:'Remote Code Execution (RCE) Response Playbook', steps:15, sev:'critical', color:C.red, desc:'Mitigate active remote code execution attacks targeting web applications.',
    actions:['Identify alarms indicating shell execution or arbitrary code execution.','Isolate the target application server from adjacent systems immediately.','Analyze web application server logs to identify exploit payloads and vector URL.','Verify if attacker achieved root/administrator level access on host.','Identify and terminate all active shell processes originating from web user accounts.','Scan the application filesystem for newly created web shells or backdoors.','Apply temporary patch, WAF filter rule, or disable the vulnerable feature.','Perform vulnerability scan to check if the application remains vulnerable.','Review log data to verify if database credentials or config files were read.','Force updates for credentials found in application configuration files.','Rebuild application instance from a clean Git commit if files were modified.','Document indicators of compromise (IPs, hashes, user-agent) for firewall blocklists.','Draft reports for legal, compliance, and executive managers.','Complete post-incident review and apply coding standards patches.','Harden operating system directory permissions and disable dangerous functions.'] },
  { title:'DNS Hijacking and Poisoning Playbook', steps:12, sev:'high', color:C.orange, desc:'Respond to unauthorized DNS zone changes and cache poisoning.',
    actions:['Identify alerts signaling unauthorized DNS changes or client redirects.','Verify DNS records against official registry master files.','Liaise with DNS registrar to lock the domain and restore correct records.','Verify registrar account security and reset credentials for administrative users.','Audit DNS cache logs to check for localized resolver poisoning.','Direct internal clients to flush local DNS resolver caches.','Analyze logs of redirected sites to determine if credentials were harvested.','Notify affected users to reset passwords if credential harvesting occurred.','Enforce DNSSEC configuration on all public domain zones.','Scan administrative workstations for credentials-stealing malware.','Document incident details and update DNS configuration rules.','Close case ticket and schedule external audit of registrar accounts.'] },
  { title:'Mobile Device / MDM Lost or Stolen Playbook', steps:10, sev:'medium', color:C.purple, desc:'Secure corporate data on lost or stolen mobile devices.',
    actions:['Receive report of lost or stolen corporate mobile device.','Locate device via MDM console if active and permitted.','Issue remote wipe command via MDM platform immediately.','Revoke active OAuth tokens and application sessions for the device.','Block device access at corporate mail gateways and VPN interfaces.','Verify if local device storage was encrypted by default policy.','Notify cell carrier to suspend SIM card service.','Monitor MDM logs to confirm successful wipe confirmation.','Document device details (serial, IMEI) and report theft to local authorities.','Issue replacement device and close incident ticket.'] },
  { title:'Kubernetes Cluster Compromise Playbook', steps:13, sev:'critical', color:C.red, desc:'Secure compromised container nodes, pods, and API endpoints.',
    actions:['Identify alerts indicating unauthorized API access or rogue pod execution.','Isolate compromised pods using Kubernetes network policies.','Terminate rogue pods and delete unauthorized YAML deployments.','Audit Kubernetes API logs to identify compromised service account credentials.','Revoke compromised tokens, certificates, and cluster roles.','Scan container registry for compromised images or injected payloads.','Harden network access to Kubernetes API server control pane.','Inspect node logs for container escape indicators or privilege escalation.','Enforce read-only root filesystems on container configuration templates.','Update cluster deployment templates to restrict execution privileges.','Verify cluster secrets integrity and rotate compromised database keys.','Close incident ticket and update container security configurations.'] },
  { title:'Shadow IT / Unauthorized SaaS Playbook', steps:10, sev:'low', color:C.blue, desc:'Identify and remediate unauthorized cloud application integrations.',
    actions:['Identify unauthorized SaaS data sharing alerts in CASB console.','Audit permissions granted to the unauthorized cloud application.','Revoke OAuth application grants and API tokens for the SaaS platform.','Notify the employee regarding policy restrictions on Shadow IT.','Assess the classification of data transferred to the unauthorized SaaS.','Request permanent data deletion from the SaaS vendor if required.','Add the SaaS domain to web filtering gateway blocklist.','Guide employee to approved corporate alternative platforms.','Document incident details and close policy compliance ticket.','Update GRC Shadow IT audit registers.'] }
];

// FORENSICS COMMAND CENTER METRICS
const FORENSICS_TOPICS = {
  windows: [
    { title: 'Event Logs Triage', cmd: 'wevtutil qe Security /q:"*[System[(EventID=4624)]]" /c:10 /rd:true /f:text', desc: 'Queries the last 10 successful authentication events (Event ID 4624) from Security log.' },
    { title: 'Registry Persistence Analysis', cmd: 'reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /s', desc: 'Lists startup applications registered under standard Local Machine Run keys.' },
    { title: 'Active Processes & Executables', cmd: 'wmic process get name,executablepath,processid,parentprocessid /format:list', desc: 'Displays detailed path and Parent PID for all running processes (identifies spoofed svchost.exe).' },
    { title: 'Network Socket Connections', cmd: 'netstat -anob | findstr /i "established"', desc: 'Shows active ESTABLISHED TCP/UDP connections along with the binary owner PID.' },
    { title: 'NTFS MFT File Timeline creation', cmd: 'fls -m C: -r \\\\.\\PhysicalDrive0 > bodyfile.txt', desc: 'Generates filesystem bodyfile mapping for SleuthKit mactime timeline generation.' }
  ],
  linux: [
    { title: 'Process Investigation', cmd: 'ps auxef | grep -v grep', desc: 'Lists running processes showing environment variables (uncovers hidden tokens/keys).' },
    { title: 'Network Socket Audit', cmd: 'ss -tupnl', desc: 'Audit listening TCP/UDP sockets with process ownership and PID tags.' },
    { title: 'Authentication Log Triage', cmd: 'grep -E "Failed|Accepted" /var/log/auth.log | tail -n 20', desc: 'Views the last 20 login attempts (helps pinpoint brute-force or successful pivoting).' },
    { title: 'Suspicious Temp File Find', cmd: 'find /tmp /dev/shm -type f -executable -mmin -120', desc: 'Finds executable files created in temporary/shared memory paths in the last 2 hours.' }
  ],
  macos: [
    { title: 'Unified Log System Triage', cmd: 'log show --predicate "eventMessage contains \'login\'" --last 10m', desc: 'Queries Apple Unified Log System for login events in the last 10 minutes.' },
    { title: 'Persistence Agents Scan', cmd: 'ls -alt ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons', desc: 'Lists items in Launch folders sorted by creation date.' },
    { title: 'Process Connection Inspect', cmd: 'lsof -i -P | grep -i "listen"', desc: 'Inspects listening local network interfaces on macOS.' }
  ],
  cloud: [
    { title: 'AWS CloudTrail Threat Hunting', cmd: 'aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin', desc: 'List console login API events across AWS account infrastructure.' },
    { title: 'Azure Sentinel Activity Fetch', cmd: 'az monitor log-analytics query -w <WorkspaceID> --analytics-query "AzureActivity | where CategoryValue == \'Administrative\' | take 20"', desc: 'Queries log analytics for the latest 20 Azure administration events.' },
    { title: 'Google Cloud IAM Logs Query', cmd: 'gcloud logging read "resource.type=project AND severity>=WARNING" --limit=20', desc: 'Reads the last 20 warnings or errors in GCP logs.' }
  ],
  network: [
    { title: 'tcpdump Packet Capture', cmd: 'tcpdump -i eth0 -w threat_traffic.pcap -c 1000 "port 80 or port 443"', desc: 'Captures first 1000 HTTP/HTTPS packets on eth0 interface to PCAP file.' },
    { title: 'DNS Traffic Investigation', cmd: 'tcpdump -n -v -i any "udp port 53"', desc: 'Real-time stdout log of DNS queries to identify C2 domain beaconing patterns.' }
  ],
  memory: [
    { title: 'Volatility Process List', cmd: 'vol -f memory.raw windows.pslist', desc: 'Volatility 3 command to extract running process structure from RAM dump.' },
    { title: 'Volatility Malware Finder', cmd: 'vol -f memory.raw windows.malfind', desc: 'Volatility 3 command scanning for injected code structures/unallocated execution pages.' }
  ],
  malware: [
    { title: 'Static String Extraction', cmd: 'strings -n 8 suspect_payload.exe | grep -E "http|https|cmd\\.exe"', desc: 'Extracts ASCII strings longer than 8 characters, filtering for URLs or command shells.' },
    { title: 'Dynamic API System Trace', cmd: 'strace -f -e trace=network,file,process ./suspect_elf', desc: 'Traces file, network, and process system calls triggered by Linux malware sample.' }
  ]
};

const COMMUNICATION_TEMPLATES = [
  {
    id: 'temp-alert',
    name: 'Security Alert Email (All Employees)',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'senderName'],
    template: (f) => `Subject: SECURITY ALERT: Potential ${f.incidentName || '[Incident Name]'} phishing vector identified

Dear Team,

Our Security Operations Center (SOC) has detected an active cybersecurity campaign targeting our internal systems, specifically involving ${f.affectedAsset || '[Affected Asset]'}.

We advise all staff to remain vigilant. If you receive emails prompting for credential verification or password resets, do not click links.

Required Action: ${f.remediationAction || '[Please report suspicious items to soc@company.com]'}.

Thank you,
${f.senderName || 'Security Operations Team'}`
  },
  {
    id: 'temp-escalation',
    name: 'Executive/C-Suite Escalation Briefing',
    fields: ['incidentName', 'impactScope', 'remediationAction', 'slaWindow'],
    template: (f) => `Subject: HIGH PRIORITY INCIDENT BRIEFING: ${f.incidentName || '[Incident Name]'}

Dear Executive Team,

This email serves as an official incident escalation report regarding ${f.incidentName || '[Incident Name]'}.

Current Findings:
- Target/Asset Impacted: ${f.impactScope || '[Scope of impact/Systems affected]'}
- Severity Level: CRITICAL

Incident Response Status:
We have initiated the official incident response playbook. Containment actions are currently underway.
Next updates are scheduled in ${f.slaWindow || '2 hours'}.

Key Mitigating Action Taken:
${f.remediationAction || '[Describe primary technical containment applied]'}

Respectfully,
Incident Commander`
  },
  {
    id: 'temp-gdpr',
    name: 'GDPR Breach Notification Draft (Authority)',
    fields: ['incidentName', 'impactScope', 'remediationAction', 'date'],
    template: (f) => `Subject: Art. 33 GDPR Notification: Security incident involving data breach

To the Lead Supervisory Authority,

We write to notify you of a personal data breach identified on ${f.date || '[Breach Discovery Date]'} concerning our corporate systems:

1. Nature of the breach:
The incident involved ${f.incidentName || '[Incident Description]'} allowing unauthorized access to databases.

2. Categories of data subjects and data records impacted:
- Scope: ${f.impactScope || '[E.g., 5000 users - Names, Addresses, Email credentials]'}

3. Remediation actions applied:
- Containment: ${f.remediationAction || '[Servers isolated, vulnerability patched, users notified]'}

We remain at your disposal for further details as the digital forensics team concludes the investigation.

Sincerely,
Data Protection Officer`
  },
  {
    id: 'temp-customer-leak',
    name: 'Customer PII Leak Notification Email',
    fields: ['incidentName', 'leakedDataTypes', 'remediationAction', 'supportContact'],
    template: (f) => `Subject: IMPORTANT: Notice of Cybersecurity Incident

Dear Valued Customer,

We are writing to inform you of a recent security incident involving some of your personal information.

What Happened:
We recently discovered unauthorized access to one of our data storage environments. Upon discovery, we immediately secured the environment and launched a forensic investigation.

What Information Was Involved:
The affected files contained information including: ${f.leakedDataTypes || '[E.g., Names, email addresses, and purchase history]'}. No credit card numbers or passwords were compromised.

What We Are Doing:
We have updated our server security protocols, isolated the affected assets, and implemented additional security layers.

What You Can Do:
We recommend that you remain vigilant against phishing attempts. 
If you have questions, please reach out to our dedicated support team at ${f.supportContact || 'support@company.com'}.

Sincerely,
Customer Support Team`
  },
  {
    id: 'temp-vendor-warning',
    name: 'Vendor Supply Chain Warning',
    fields: ['incidentName', 'sharedAPI', 'remediationAction', 'date'],
    template: (f) => `Subject: SECURITY NOTICE: API Key Revocation due to Incident

Dear Partner,

As part of our commitment to security, we are notifying you of a potential security incident on our systems identified on ${f.date || '[Incident Date]'}.

To protect our shared infrastructure, we have revoked the following integrations/API keys:
- Affected Integration: ${f.sharedAPI || '[Shared API Connection / Credential ID]'}

We request that you verify your API access logs for any anomalous requests and update credentials on your end.

Remediation Action Required:
Please rotate the client keys and confirm your system integrity before requesting new credentials from: ${f.remediationAction || 'security@company.com'}.

Best regards,
Vendor Management Security Team`
  },
  {
    id: 'temp-press-release',
    name: 'Ransomware Public Press Release',
    fields: ['incidentName', 'restorationStatus', 'remediationAction', 'prSpokesperson'],
    template: (f) => `Subject: PRESS STATEMENT: Corporate Security Incident Update

FOR IMMEDIATE RELEASE

[City, Country] — Our organization recently experienced a cyberattack that disrupted some of our operational systems. We immediately activated our incident response plans and engaged external cybersecurity experts.

We can confirm that the incident involved a ransomware infection targeting our administrative network. Our critical production lines remain functional.

Restoration Status:
${f.restorationStatus || 'Core email and database services are currently being restored from clean offline backups.'}

Data Privacy:
We are conducting a thorough review to determine if any corporate or personal data was accessed. We will notify any affected individuals directly as required by law.

PR Contact:
Please address all media inquiries to: ${f.prSpokesperson || 'press@company.com'}.`
  },
  {
    id: 'temp-negotiation-init',
    name: 'Ransom Negotiation Initial Response',
    fields: ['incidentName', 'actorAlias', 'remediationAction', 'date'],
    template: (f) => `Subject: Secure Chat Channel Initial Contact - Ref: ${f.incidentName || 'INC-2026'}

To ${f.actorAlias || 'Support Team'},

We have received your message regarding our files. 

We require proof of decryption capability. Please decrypt the attached test file (which contains no sensitive information) and send it back to this channel.

We also request the list of specific directories or data categories you claim to have exfiltrated so we can evaluate your claims.

Regards,
Security Officer`
  },
  {
    id: 'temp-le-report',
    name: 'Law Enforcement Incident Notification',
    fields: ['incidentName', 'attackerIP', 'impactScope', 'date'],
    template: (f) => `Subject: CYBERCRIME REPORT: Authorization Breach at Company Corp

To the Cyber Crimes Division,

We wish to file a formal cybercrime report regarding an unauthorized system access incident identified on ${f.date || '[Discovery Date]'} at our corporate network.

Incident Summary:
- Type of Attack: ${f.incidentName || 'Unauthorized access / Remote Code Execution'}
- Target Systems: ${f.impactScope || 'Admin server cluster'}
- Identified Attacker IPs: ${f.attackerIP || '185.220.101.4'}

We have preserved memory dumps, server access logs, and firewall PCAP files for forensic review. Please let us know the assigned officer and case number.

Sincerely,
Head of Information Security`
  },
  {
    id: 'temp-insurance-claim',
    name: 'Cyber Insurance Claim Notification',
    fields: ['incidentName', 'estimatedCost', 'remediationAction', 'policyNumber'],
    template: (f) => `Subject: CLAIM NOTIFICATION: Policy No ${f.policyNumber || 'POL-99281'} - Cyber Incident

Dear Claims Department,

We are writing to submit a formal incident notification under our Cyber Liability Insurance policy:

Policy Details:
- Policy Number: ${f.policyNumber || 'POL-99281'}
- Incident Type: ${f.incidentName || 'Ransomware Extortion Event'}

Description of Event:
An incident was identified where system servers were encrypted. External forensics teams have been engaged to handle containment.

Estimated Business Interruption Impact:
- Target SLA for restoration: ${f.remediationAction || '48 Hours'}
- Estimated financial cost: ${f.estimatedCost || '$150,000'}

Please assign a claims adjuster and provide details on approved incident response providers.

Sincerely,
Chief Financial Officer`
  },
  {
    id: 'temp-helpdesk-reset',
    name: 'Helpdesk Password Reset Campaign',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'senderName'],
    template: (f) => `Subject: ACTION REQUIRED: Mandatory password reset for ${f.affectedAsset || 'Active Directory'}

Dear Employee,

Due to a security update regarding ${f.incidentName || 'potential credential exposure'}, all employee accounts must undergo a mandatory password reset.

How to Reset Your Password:
1. Log out of your corporate workstation.
2. Press Ctrl+Alt+Delete and select "Change a password".
3. Your new password must be at least 15 characters long and contain uppercase, lowercase, numbers, and symbols.

Required Action: ${f.remediationAction || 'Please perform this reset before the end of the business day to avoid account suspension.'}

If you require assistance, please contact the IT Helpdesk at extension 4357.

Regards,
${f.senderName || 'IT Service Desk Manager'}`
  },
  {
    id: 'temp-vendor-audit',
    name: 'Third-party Security Audit Request',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'date'],
    template: (f) => `Subject: Urgent Security Audit request regarding ${f.affectedAsset || 'Software Integration'}

Dear Vendor Partner,

Following recent security advisories regarding ${f.incidentName || 'vulnerabilities in shared dependencies'}, we require all third-party vendors to complete a security verification audit by ${f.date || '[Due Date]'}.

Verification Requirements:
1. Provide proof of patches applied to address the vulnerability.
2. Confirm if your environment has experienced any indicators of compromise.
3. Detail the compensating controls you have applied: ${f.remediationAction || '[Describe secure configuration overrides]'}

Please return the completed security assessment questionnaire within 48 hours.

Sincerely,
Third-Party Risk Management Team`
  },
  {
    id: 'temp-review-agenda',
    name: 'Post-Incident Review Meeting Agenda',
    fields: ['incidentName', 'impactScope', 'remediationAction', 'date'],
    template: (f) => `Subject: MEETING AGENDA: Post-Incident Review - ${f.incidentName || 'Incident Ref'}

Hi Team,

Please find below the agenda for the Post-Incident Review meeting scheduled for ${f.date || '[Meeting Date]'} to discuss the recent security incident.

Meeting Objectives:
1. Chronology of events (Detection to Resolution) for ${f.impactScope || 'affected systems'}.
2. Analysis of the root cause.
3. Review of the containment and mitigation steps taken: ${f.remediationAction || 'Vulnerability patching & logs review'}.
4. Identification of gaps in playbooks, detection systems, or communication.
5. Assignment of action items for long-term hardening.

Please ensure your department's timeline details are uploaded to the shared folder before the meeting.

Best regards,
Incident Commander`
  },
  {
    id: 'temp-actor-ack',
    name: 'Threat Actor Contact Acknowledgement',
    fields: ['incidentName', 'actorAlias', 'remediationAction', 'date'],
    template: (f) => `Subject: Case Reference: ${f.incidentName || 'INC-2026'} - Message Received

To ${f.actorAlias || 'Threat Group Contact'},

We acknowledge receipt of your message regarding our data systems.

We have forwarded your claims and the sample file names to our executive committee for consideration. As we operate across multiple international time zones, we will require until ${f.date || 'tomorrow at 12:00 UTC'} to compile their response.

We will contact you via this channel once we have instructions.

Regards,
Corporate Security Representative`
  },
  {
    id: 'temp-dpo-note',
    name: 'DPO Internal Briefing Note',
    fields: ['incidentName', 'impactScope', 'remediationAction', 'date'],
    template: (f) => `Subject: DPO BRIEFING: Potential Personal Data Breach - ${f.incidentName || 'Event Ref'}

MEMORANDUM

TO: Executive Management
FROM: Data Protection Officer
DATE: ${f.date || 'June 3, 2026'}
SUBJECT: Preliminary assessment of data security incident

This briefing note summarizes the potential personal data breach involving ${f.impactScope || 'CRM database server'}:

1. Summary of Incident:
We identified unauthorized extraction of database tables on the affected server.

2. Impact on Data Subjects:
Preliminary analysis shows that records containing names, email addresses, and hashing keys were accessed. 

3. Mitigation Actions:
- Isolated target database server.
- Applied patch: ${f.remediationAction || 'SQL Injection fix code'}.

4. Regulatory Notification Assessment:
Under GDPR Article 33, we have 72 hours from discovery to notify the regulator. We are preparing the draft notifications now.

Regards,
Data Protection Officer`
  },
  {
    id: 'temp-dora-notice',
    name: 'DORA Compliance Notification (EU Regulator)',
    fields: ['incidentName', 'impactScope', 'remediationAction', 'policyNumber'],
    template: (f) => `Subject: DORA Regulation: Major ICT-related incident notification - Ref: ${f.policyNumber || 'DORA-992'}

To the National Competent Authority,

Pursuant to Article 19 of Regulation (EU) 2022/2554 (DORA), we submit this initial notification of a major ICT-related incident:

1. Description of the incident:
The incident involved ${f.incidentName || 'unauthorized systems access and temporary server outage'} affecting core financial applications.

2. Impact on financial services:
- Critical functions affected: ${f.impactScope || 'Payment processing operations'}
- Estimated duration: ${f.remediationAction || 'Restoration within 3 hours'}

We will submit the intermediate report within the statutory timeframe as additional forensic findings are compiled.

Sincerely,
Chief Risk Officer`
  },
  {
    id: 'temp-media-response',
    name: 'Media Response Statement (PR Dept)',
    fields: ['incidentName', 'restorationStatus', 'remediationAction', 'prSpokesperson'],
    template: (f) => `Subject: STATEMENT: Cybersecurity Incident Update

FOR IMMEDIATE RELEASE

[City, Country] — Our organization recently experienced a cyber security event that has affected some of our systems. 

Upon identifying the issue, we immediately initiated our response protocols, isolated the affected systems, and began a comprehensive investigation.

We are working diligently to minimize disruption to our clients. 
${f.restorationStatus || 'Core transactional systems have been restored, and our public web portals are operational.'}

We are working in close cooperation with law enforcement and cybersecurity agencies.

Media inquiries:
Contact: ${f.prSpokesperson || 'media@company.com'}
Phone: +1-555-0199`
  },
  {
    id: 'temp-ddos-notice',
    name: 'Active DDoS Website Down User Notice',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'slaWindow'],
    template: (f) => `Subject: NOTICE: Temporary service disruption affecting ${f.affectedAsset || 'Web Portals'}

Dear Customer,

We are currently experiencing a temporary network outage affecting our public website and portal login systems.

What is happening:
Our network is experiencing a high volume of traffic requests, commonly known as a ${f.incidentName || 'Distributed Denial of Service (DDoS)'} event.

What we are doing:
Our security engineers are working in cooperation with our CDN provider to filter malicious traffic. No customer database systems have been breached.

Expected Resolution Window:
We expect full service recovery within ${f.slaWindow || '1 hour'}.

We apologize for any inconvenience caused.

Sincerely,
System Operations Team`
  },
  {
    id: 'temp-phish-simulation',
    name: 'Phishing Campaign Simulation Feedback Notice',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'senderName'],
    template: (f) => `Subject: RESULTS: Phishing Simulation Campaign - ${f.incidentName || 'Q2 Simulation'}

Dear Employees,

We recently conducted our quarterly phishing simulation campaign. The target email simulated a ${f.affectedAsset || 'fake corporate shared document notification'}.

Key Statistics:
- Click Rate: 4.2% (Down from 8% last quarter)
- Reporting Rate: 72% (Excellent reporting!)

If you clicked the link, this serves as a reminder to check the sending address before entering credentials.

Tips for Phishing Detection:
- Verify SPF/DMARC headers if suspicious.
- Reporting Action: ${f.remediationAction || 'Always use the "Report Phishing" button in Outlook.'}

Thank you for helping keep our company secure.

Regards,
${f.senderName || 'Security Education Team'}`
  },
  {
    id: 'temp-awareness-bulletin',
    name: 'Employee Security Awareness Bulletin',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'senderName'],
    template: (f) => `Subject: SECURITY BULLETIN: Protecting ${f.affectedAsset || 'Corporate Credentials'} against modern vectors

Dear Team,

As threat actors employ increasingly sophisticated techniques, we wish to share key guidelines to protect our corporate assets.

Current threats observed:
We have seen an increase in ${f.incidentName || 'deepfake voice phishing (vishing) and session token theft'} across our industry.

Best Practices:
1. Double-verify any verbal request for wire transfers or password resets.
2. Never share multi-factor authentication (MFA) codes with anyone.

Security Action: ${f.remediationAction || 'Report any suspicious phone calls or SMS messages to the security hotline immediately.'}

Thank you for your dedication to security.

${f.senderName || 'Information Security Team'}`
  },
  {
    id: 'temp-contractor-offboard',
    name: 'Off-boarding Compromised Contractor Notice',
    fields: ['incidentName', 'affectedAsset', 'remediationAction', 'date'],
    template: (f) => `Subject: NOTICE: Immediate Account Revocation and Device Retrieval - Ref: ${f.incidentName || 'Contractor Audit'}

Dear Contractor,

We are writing to notify you that access credentials associated with your contract have been suspended effective ${f.date || 'immediately'}.

Reason for suspension:
Our security systems detected anomalous access patterns originating from your credentials, suggesting a compromise of ${f.affectedAsset || 'your laptop token files'}.

Required Action:
1. Please ship all company-owned hardware back to the office by ${f.date || 'end of week'}.
2. Contact our forensic security team at ${f.remediationAction || 'incident@company.com'} to coordinate a remote analysis of the laptop device.

Best regards,
Information Security Officer`
  }
];

const lensColors = { aws:'#fb923c', azure:'#38bdf8', gcp:'#10b981', hybrid:'#a78bfa' };

const quickWins = {
  aws: [
    {
      title: 'Enable MFA on IAM & Root Accounts',
      steps: [
        'Log into the AWS Management Console as an administrator.',
        'Navigate to the IAM Console -> Users -> Select target user -> Security Credentials.',
        'Click "Assign MFA device" and select Virtual MFA (Google Authenticator, Duo).',
        'Scan the QR code, input two consecutive codes, and click "Assign MFA".',
        'Verify root MFA is active on the IAM Dashboard root alerts banner.'
      ],
      cli: 'aws iam create-virtual-mfa-device --virtual-mfa-device-name AdministratorMFADevice\naws iam enable-mfa-device --user-name admin --serial-number arn:aws:iam::123456789012:mfa/AdministratorMFADevice --authentication-code1 123456 --authentication-code2 789012',
      impact: 'Critical', difficulty: 'Easy'
    },
    {
      title: 'Enforce Global S3 Block Public Access',
      steps: [
        'Open the Amazon S3 Console.',
        'In the left navigation pane, select "Block Public Access (account settings)".',
        'Click "Edit", check "Block all public access", and click "Save changes".',
        'Enter "confirm" in the verification dialog to lock down all S3 resources.'
      ],
      cli: 'aws s3control put-public-access-block --account-id 123456789012 --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true',
      impact: 'Critical', difficulty: 'Easy'
    },
    {
      title: 'Enable Amazon GuardDuty Threat Detection',
      steps: [
        'Navigate to the GuardDuty Console.',
        'Click "Get Started" and select "Enable GuardDuty".',
        'Verify VPC Flow Log, DNS Log, and CloudTrail event analysis are active.'
      ],
      cli: 'aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES',
      impact: 'High', difficulty: 'Easy'
    },
    {
      title: 'Enable CloudTrail Logging in All Regions',
      steps: [
        'Open the CloudTrail Console and click "Create trail".',
        'Provide a name, select "Apply trail to all regions", and choose a secure log-bucket.',
        'Enable log file validation to prevent tampering and click "Create".'
      ],
      cli: 'aws cloudtrail create-trail --name OrgGlobalTrail --s3-bucket-name secure-trail-logs-bucket --is-multi-region-trail --enable-log-file-validation',
      impact: 'High', difficulty: 'Medium'
    }
  ],
  azure: [
    {
      title: 'Enable MFA & Entra ID Conditional Access',
      steps: [
        'Sign in to the Microsoft Entra admin center as Conditional Access Administrator.',
        'Browse to Identity -> Protection -> Conditional Access.',
        'Select "Create new policy", target all users, and require MFA for Cloud apps.',
        'Set policy state to "Report-only" for verification, then "On" to enforce.'
      ],
      cli: 'New-MgIdentityConditionalAccessPolicy -DisplayName "Enforce MFA" -State "enabled"',
      impact: 'Critical', difficulty: 'Medium'
    },
    {
      title: 'Block Public Access on Storage Accounts',
      steps: [
        'Go to Azure Portal -> Storage Accounts.',
        'Select the storage account, then navigate to Configuration under Settings.',
        'Set "Allow Blob public access" to Disabled and click Save.'
      ],
      cli: 'az storage account update --name mystorageacct --resource-group myrg --allow-blob-public-access false',
      impact: 'Critical', difficulty: 'Easy'
    },
    {
      title: 'Enable Defender for Cloud Standard Tier',
      steps: [
        'Navigate to Microsoft Defender for Cloud.',
        'Under Management, select "Environment settings".',
        'Click on your Subscription, select Defender plans, and toggle plans to "On" (Servers, Storage).',
        'Click Save.'
      ],
      cli: 'az security pricing create --name "VirtualMachines" --tier "Standard"',
      impact: 'High', difficulty: 'Easy'
    },
    {
      title: 'Enforce Key Vault Soft-Delete Protection',
      steps: [
        'Go to Key Vaults -> Select key vault.',
        'Under Properties, verify Soft-delete and Purge protection are enabled.',
        'If not, run CLI to update settings to prevent ransomware key destruction.'
      ],
      cli: 'az keyvault update --name myvault --resource-group myrg --enable-purge-protection true --enable-soft-delete true',
      impact: 'High', difficulty: 'Medium'
    }
  ],
  gcp: [
    {
      title: 'Enable Organization Audit Logging',
      steps: [
        'Go to IAM & Admin -> Audit Logs in Google Cloud Console.',
        'Select all services and enable "Admin Read", "Data Read", and "Data Write" logs.',
        'Click Save to record administrative actions across all folders.'
      ],
      cli: 'gcloud resource-manager org-policies set-policy policy.yaml --organization=YOUR_ORG_ID',
      impact: 'Critical', difficulty: 'Medium'
    },
    {
      title: 'Implement Uniform Bucket-Level Access',
      steps: [
        'Open the Cloud Storage browser in GCP Console.',
        'Select your target bucket, go to the Permissions tab.',
        'Click "Switch to uniform" under Access Control to prevent ad-hoc object ACL leaks.'
      ],
      cli: 'gsutil uniformbucketlevelaccess set on gs://my-secure-bucket',
      impact: 'High', difficulty: 'Easy'
    },
    {
      title: 'Restrict Service Account Key Creation',
      steps: [
        'Navigate to IAM & Admin -> Organization Policies.',
        'Search for the constraint "iam.disableServiceAccountKeyCreation".',
        'Click Edit, select Customize, and set enforcement to "On".'
      ],
      cli: 'gcloud beta resource-manager org-policies enable-enforce iam.disableServiceAccountKeyCreation --project=my-project',
      impact: 'High', difficulty: 'Easy'
    },
    {
      title: 'Configure VPC Service Controls Perimeter',
      steps: [
        'Go to Security -> VPC Service Controls.',
        'Click "New Perimeter", define a perimeter name, and select protected services (e.g. BigQuery, GCS).',
        'Add designated project resources to lock down access behind network gates.'
      ],
      cli: 'gcloud access-context-manager perimeters create myPerimeter --title="SecurePerimeter" --resources=projects/123456 --restricted-services=storage.googleapis.com',
      impact: 'Critical', difficulty: 'Hard'
    }
  ],
  hybrid: [
    {
      title: 'Establish Central Identity Provider (IdP)',
      steps: [
        'Choose a federated identity manager (e.g. Entra ID, Okta).',
        'Configure SAML 2.0 or OIDC connectors to link AWS IAM Identity Center and GCP Workload Identity.',
        'Implement directory synchronization to automate provisioning and revoke orphaned accounts.'
      ],
      cli: '# Run terraform registry modules for federated SSO\nterraform apply -target=module.sso_federation',
      impact: 'Critical', difficulty: 'Hard'
    },
    {
      title: 'Deploy Cross-Cloud CSPM Scanner',
      steps: [
        'Set up a Cloud Security Posture Management platform.',
        'Generate secure API credentials for AWS, Azure, and GCP.',
        'Link accounts to scan configuration baselines against CIS Benchmarks hourly.'
      ],
      cli: '# Install Prisma Cloud / Defender for Cloud agent collectors\nhelm install cspm-agent prisma/cspm-collector -n security',
      impact: 'High', difficulty: 'Medium'
    },
    {
      title: 'Deploy HashiCorp Vault Secrets Manager',
      steps: [
        'Initialize HashiCorp Vault cluster in HA mode across regional subnets.',
        'Enable AppRole or Cloud-native authentication (AWS IAM, GCP IAM, Azure Managed Identity).',
        'Migrate hardcoded credentials to Vault dynamic engines with strict TTL controls.'
      ],
      cli: 'vault secrets enable -path=kv-v2 kv-v2\nvault kv put kv-v2/database password="supersecure"',
      impact: 'High', difficulty: 'Medium'
    },
    {
      title: 'Implement Immutable IaC CI/CD Pipelines',
      steps: [
        'Write infrastructure definitions in Terraform or OpenTofu.',
        'Integrate Checkov, tfsec, or Terrascan inside GitHub Actions or GitLab CI.',
        'Block merge requests that introduce security group violations or unencrypted volumes.'
      ],
      cli: 'checkov -d ./terraform-infra --framework terraform --soft-fail',
      impact: 'High', difficulty: 'Medium'
    }
  ]
};

const archLenses = {
  aws: [
    {
      title: 'Identity & Privilege',
      desc: 'IAM policies, roles, users, MFA, password policies. Implement a robust multi-account strategy using AWS Organizations and IAM Identity Center (formerly AWS SSO). Establish Service Control Policies (SCPs) at the root and OU levels to deny unauthorized service utilization, enforce geographical region locks, and forbid actions like turning off CloudTrail.',
      badges: ['IAM', 'STS', 'SSO', 'Organizations'],
      details: 'Enforce least privilege on all roles using IAM Access Advisor. Create customer-managed policies with precise action blocks instead of wildcard access (*). Enforce IAM MFA rules on root accounts, block credentials unused for more than 90 days, and audit active trust policies regularly.'
    },
    {
      title: 'Network Exposure',
      desc: 'VPC architecture, security groups, NACLs, public endpoints, and AWS WAF. Restrict access by deploying resources in private subnets and routing outbound traffic through NAT Gateways. Apply security groups as stateful firewalls at the instance level and network access control lists (NACLs) as stateless firewalls at the subnet boundary.',
      badges: ['VPC', 'SG', 'NACL', 'WAF'],
      details: 'Deploy databases and backend nodes inside isolated private subnets. Ensure all security groups act as stateful firewalls allowing specific source IPs and ports only. Run AWS WAF with rate-limiting rules and OWASP Top 10 web attack blocks at entry points.'
    },
    {
      title: 'Logging & Monitoring',
      desc: 'CloudTrail, CloudWatch, GuardDuty, AWS Config, and Inspector. Activate AWS CloudTrail in all regions to capture all API actions, sending logs to a dedicated, write-once-read-many (WORM) S3 bucket in a secure log archive account. Enable GuardDuty for continuous threat detection across VPC flows, DNS queries, and CloudTrail events.',
      badges: ['CloudTrail', 'GuardDuty', 'Config'],
      details: 'Inbound GuardDuty logs must feed a centralized Security Analytics account. Utilize AWS Config to automatically detect and auto-remediate non-compliant configurations (e.g. public S3 buckets) via Lambda targets.'
    },
    {
      title: 'Storage & Backup',
      desc: 'S3 policies, EBS encryption, KMS key management, and backup routines. Enforce AWS KMS Customer Managed Keys (CMKs) with key rotation policies for all S3 buckets, EBS volumes, and RDS databases. Enable S3 Block Public Access globally at the account level. Implement S3 Object Lock in compliance mode.',
      badges: ['S3', 'EBS', 'KMS', 'Backup'],
      details: 'Configure AWS Backup with vault locks and cross-account copying to protect against ransomware. Ensure encryption keys are isolated using dedicated KMS resource policies.'
    },
    {
      title: 'Workload Hardening',
      desc: 'EC2 instance hardening, Lambda function security, and container scanning. Run regular Amazon Inspector vulnerability assessments on EC2 nodes. Implement AWS Systems Manager (SSM) Session Manager to eliminate SSH/RDP ingress ports. For ECS and EKS workloads, integrate container image scanning.',
      badges: ['EC2', 'Lambda', 'ECS', 'EKS'],
      details: 'Integrate container image scanning at the ECR registry level. Enforce read-only root filesystems on container tasks, and apply IAM Roles for Service Accounts (IRSA) to restrict pod privileges.'
    },
    {
      title: 'Resilience & DR',
      desc: 'Multi-AZ configurations, cross-region datastores replication, and test failover plans to guarantee high availability. Distribute application layers across at least three Availability Zones. Configure RDS Multi-AZ deployments with automatic failover, and utilize Route 53 routing policies.',
      badges: ['Multi-AZ', 'RDS', 'Route53'],
      details: 'Set up Amazon Route 53 Active-Passive routing policies with health checks, and run quarterly tabletop drills simulating complete regional outages to ensure RTO and RPO limits are satisfied.'
    }
  ],
  azure: [
    {
      title: 'Identity & Privilege',
      desc: 'Entra ID, RBAC, PIM, Conditional Access, and MFA. Manage administrator permissions using Privileged Identity Management (PIM) with just-in-time activation logs. Enforce Microsoft Entra ID Conditional Access policies requiring multi-factor authentication (MFA) and compliant hybrid devices for access.',
      badges: ['Entra ID', 'RBAC', 'PIM', 'CA'],
      details: 'Remove standing administrator permissions; require approval and ticket references for role elevations. Implement regular Access Reviews for all critical subscriptions.'
    },
    {
      title: 'Network Exposure',
      desc: 'Virtual Networks (VNets), NSGs, Azure Firewall, and Application Gateway WAF. Enforce network isolation using private endpoints and Private Link connections to storage assets, databases, and key vaults. Use Network Security Groups (NSGs) to restrict inter-subnet communications.',
      badges: ['VNet', 'NSG', 'Firewall', 'WAF'],
      details: 'Deploy Hub-and-Spoke network topology with centralized Azure Firewall processing all egress traffic. Enable WAF v2 on Application Gateways to protect public endpoints.'
    },
    {
      title: 'Logging & Monitoring',
      desc: 'Azure Monitor, Defender for Cloud, Sentinel, and Activity Logs. Aggregate security and diagnostic logs into central Log Analytics workspaces. Configure Microsoft Sentinel as cloud-native SIEM to correlate activity logs with threat intelligence feeds. Enable Defender for Cloud alerts.',
      badges: ['Monitor', 'Defender', 'Sentinel'],
      details: 'Configure alerts for unusual resource creations, policy violations, and suspicious tenant administration activities. Enforce workspace data retention parameters.'
    },
    {
      title: 'Storage & Backup',
      desc: 'Blob storage encryption, Key Vault HSM management, and Azure Backup. Encrypt storage accounts using Customer-Managed Keys (CMKs) hosted in FIPS 140-2 Level 3 Azure Key Vaults. Enable soft-delete and purge protection on Key Vault instances to resist credential destruction.',
      badges: ['Blob', 'Key Vault', 'Backup'],
      details: 'Configure Azure Backup policies with multi-user authorization (MUA) for deleting backup recovery points. Isolate storage account access keys using Azure RBAC role assignments.'
    },
    {
      title: 'Workload Hardening',
      desc: 'Virtual Machine hardening, AKS cluster security, App Service, and Azure Functions. Enforce Azure Policy constraints to block VMs without secure boot options. Run Microsoft Defender vulnerability scanners on server workloads and container registries. Harder AKS API servers.',
      badges: ['VM', 'AKS', 'App Svc'],
      details: 'Restrict AKS API access to authorized IP ranges. Implement Azure App Service isolated plans with private endpoints, and enforce TLS 1.2/1.3 parameters.'
    },
    {
      title: 'Resilience & DR',
      desc: 'Availability Zones, Azure Site Recovery (ASR), and geo-redundant backups. Distribute compute nodes across multiple Azure Availability Zones. Configure Azure Site Recovery for automated VM replication and failover across paired regions.',
      badges: ['AZ', 'ASR', 'Backup'],
      details: 'Test recovery drills using isolated ASR test networks to verify recovery workflows without interrupting active production resources.'
    }
  ],
  gcp: [
    {
      title: 'Identity & Privilege',
      desc: 'Google Cloud IAM, Workload Identity federation, and Org Policy Constraints. Manage access utilizing Google Cloud Identity and access control lists. Enforce Organization Policy constraints globally to establish directory trust and block service account key creations.',
      badges: ['IAM', 'Workload ID', 'Org Policy'],
      details: 'Utilize Workload Identity Federation instead of static JSON keys for GitHub Actions and external clouds. Establish regular IAM recommender checks to prune unused roles.'
    },
    {
      title: 'Network Exposure',
      desc: 'Virtual Private Cloud (VPC), Shared VPCs, Cloud Armor, and Private Google Access. Design regional subnets within a Global VPC structure. Use Cloud Armor policies to block DDoS attacks and filter inbound HTTP requests. Enforce private connectivity using VPC service controls.',
      badges: ['VPC', 'Firewall', 'Cloud Armor'],
      details: 'Implement Shared VPC architectures to isolate network management from development projects. Block external IP assignments on compute instances using org-level policies.'
    },
    {
      title: 'Logging & Monitoring',
      desc: 'Cloud Logging, Security Command Center (SCC), and Chronicle. Send GCP logs to Cloud Logging buckets. Enable Security Command Center Premium to identify misconfigurations and malicious actors. Link logs to Google Chronicle SIEM.',
      badges: ['Logging', 'SCC', 'Chronicle'],
      details: 'Enable admin audit logs for all resource mutations. Run continuous compliance monitors against CIS Google Cloud Computing Foundations benchmarks.'
    },
    {
      title: 'Storage & Backup',
      desc: 'Cloud Storage (GCS) encryption, Cloud KMS keys, and Backup for GKE. Encrypt Cloud Storage buckets using Customer-Managed Encryption Keys (CMEK) via Cloud KMS. Enable uniform bucket-level access to prevent ACL authorization conflicts.',
      badges: ['GCS', 'CMEK', 'Cloud KMS'],
      details: 'Configure GCS object versioning and object retention lock policies to secure files. Manage key rotation strategies and access control policies in Cloud KMS.'
    },
    {
      title: 'Workload Hardening',
      desc: 'GKE security profiles, Cloud Run boundaries, and Binary Authorization. Harder GKE clusters using shielded nodes and Container-Optimized OS. Implement Binary Authorization to verify image signatures before container deployments.',
      badges: ['GKE', 'Cloud Run', 'BinAuth'],
      details: 'Deploy Cloud Run workloads behind Cloud Load Balancers with Cloud Armor. Restrict GKE metadata server access from within running containers.'
    },
    {
      title: 'Resilience & DR',
      desc: 'Multi-regional GCP configurations, Cloud Spanner database, and backup routines. Distribute resources across multiple GCP regions. Configure Spanner databases to support multi-region configurations with synchronous replication.',
      badges: ['Multi-Region', 'Spanner'],
      details: 'Perform automated snapshot operations on Persistent Disks and implement cross-region bucket replication routines for disaster recovery scenarios.'
    }
  ],
  hybrid: [
    {
      title: 'Unified Identity',
      desc: 'Establish directory services across multiple cloud providers (AWS, Azure, GCP). Implement identity federation using Okta or Entra ID. Automate user onboarding and termination across all endpoints.',
      badges: ['Entra ID', 'Okta', 'SSO'],
      details: 'Configure Single Sign-On (SSO) and map cross-cloud security groups to local workspace permissions. Audit orphaned developer accounts monthly.'
    },
    {
      title: 'Network Connectivity',
      desc: 'Configure IPsec VPNs, ExpressRoute, Direct Connect, and Transit Gateway routing. Secure hybrid network pipes using encrypted links and stateful routing configurations.',
      badges: ['VPN', 'ExpressRoute', 'Transit GW'],
      details: 'Implement active-active network connections with redundant path routes. Encrypt all communication lines using TLS 1.3 or MACsec interfaces.'
    },
    {
      title: 'Centralized Logging',
      desc: 'Establish unified security operations (SIEM/SOAR) analyzing logs from AWS, Azure, GCP, and on-premises datacenters. Integrate event streams to detect multi-cloud lateral movement.',
      badges: ['SIEM', 'SOC', 'Log Pipeline'],
      details: 'Configure log filters to sanitize data before archiving. Implement automatic response playbooks to lock compromised credentials across all clouds.'
    },
    {
      title: 'CSPM Coverage',
      desc: 'Deploy Cloud Security Posture Management platforms to monitor security compliance across all environments from a single dashboard.',
      badges: ['CSPM', 'Prisma', 'Defender'],
      details: 'Run compliance checks against NIST SP 800-53, PCI-DSS, and SOC 2 frameworks. Automate compliance status reporting across all active subscriptions.'
    },
    {
      title: 'Secrets Management',
      desc: 'Utilize HashiCorp Vault or Cloud Key Management Services to share credentials securely across clouds. Implement dynamic secrets with short time-to-live attributes.',
      badges: ['Vault', 'Key Vault', 'Secrets Mgr'],
      details: 'Configure vault rotation engines to automatically change database credentials every 24 hours. Prevent hardcoded keys in application repos.'
    },
    {
      title: 'DR & Continuity',
      desc: 'Formulate disaster recovery procedures covering cross-cloud failovers. Test backup integrity and data migration workflows.',
      badges: ['Multi-Cloud DR', 'RTO/RPO'],
      details: 'Execute failover drills between cloud providers twice a year to verify recovery time objectives (RTO) and recovery point objectives (RPO).'
    }
  ]
};

const deepChecks = {
  aws: [
    { q:'Are IAM roles using least privilege?',       e:'IAM policy attachments, Access Advisor reports', r:'Privilege escalation, lateral movement' },
    { q:'Is VPC flow logging enabled?',               e:'VPC Flow Logs, CloudWatch log groups', r:'No network visibility, delayed breach detection' },
    { q:'Are S3 buckets encrypted?',                  e:'S3 encryption settings, KMS key policies', r:'Data exposure, compliance violation' },
    { q:'Is root account secured?',                   e:'Root MFA status, access key rotation', r:'Full account compromise' },
    { q:'Are security groups regularly reviewed?',    e:'SG inventory, unused/overly permissive rules', r:'Unintended network exposure' },
    { q:'Is cross-account access controlled?',        e:'Resource policies, IAM trust policies, SCPs', r:'Unauthorized cross-account access' },
  ],
  azure: [
    { q:'Are privileged roles managed via PIM?',      e:'PIM activation logs, eligible vs active assignments', r:'Standing privileges, credential theft impact' },
    { q:'Is network segmentation enforced?',          e:'VNet peering, NSG rules, route tables', r:'Lateral movement across workloads' },
    { q:'Are storage accounts encrypted?',            e:'Encryption settings, CMK vs Microsoft-managed', r:'Data exposure, compliance failure' },
    { q:'Is Sentinel properly configured?',           e:'Data connectors, analytics rules, workbooks', r:'Delayed threat detection' },
    { q:'Are service principals reviewed?',           e:'App registration inventory, secret expiration', r:'Compromised service principal access' },
    { q:'Is backup tested and verified?',             e:'Backup job status, restore test results', r:'Data loss during incident' },
  ],
  gcp: [
    { q:'Is org-level audit logging enabled?',        e:'Audit log configuration, data access logs', r:'No visibility into admin actions' },
    { q:'Are workload identities used?',              e:'Service account key inventory, WI bindings', r:'Key compromise, lateral movement' },
    { q:'Is Security Command Center active?',         e:'SCC dashboard, finding configuration', r:'Undetected vulnerabilities' },
    { q:'Are VPC firewall rules minimal?',            e:'Firewall rule inventory, hierarchical firewalls', r:'Network exposure, lateral movement' },
    { q:'Is GKE node auto-upgrade enabled?',          e:'GKE cluster settings, node pool configurations', r:'Unpatched workload vulnerabilities' },
    { q:'Are org policies enforced?',                 e:'Org Policy constraints, violation reports', r:'Policy bypass, compliance failure' },
  ],
  hybrid: [
    { q:'Is identity consistent across clouds?',      e:'SSO configuration, user provisioning logs', r:'Inconsistent access, orphaned accounts' },
    { q:'Are network connections encrypted?',         e:'VPN/IPSec config, TLS settings', r:'Data in transit exposure' },
    { q:'Is logging centralized?',                    e:'Log pipeline architecture, retention, correlation', r:'Fragmented visibility, delayed detection' },
    { q:'Are policies consistent?',                   e:'CSPM reports, IaC scan results', r:'Inconsistent security posture' },
    { q:'Is DR tested across clouds?',                e:'DR test reports, RTO/RPO metrics', r:'Failed recovery during incident' },
    { q:'Are secrets managed centrally?',             e:'Vault config, rotation policies, access logs', r:'Secret sprawl, credential theft' },
  ],
};

/* Cloud provider comparison tables */
const GENERAL_MAPPING = [
  { category:'Compute',          feature:'Virtual Machines',            aws:'EC2',                  azure:'Virtual Machines',      gcp:'Compute Engine'       },
  { category:'Compute',          feature:'Serverless Functions',        aws:'Lambda',               azure:'Azure Functions',        gcp:'Cloud Functions'      },
  { category:'Compute',          feature:'Containers (Managed K8s)',    aws:'EKS',                  azure:'AKS',                   gcp:'GKE'                  },
  { category:'Storage',          feature:'Object Storage',              aws:'S3',                   azure:'Blob Storage',           gcp:'Cloud Storage'        },
  { category:'Storage',          feature:'Block Storage',               aws:'EBS',                  azure:'Managed Disks',          gcp:'Persistent Disk'      },
  { category:'Storage',          feature:'File Storage',                aws:'EFS',                  azure:'Azure Files',            gcp:'Filestore'            },
  { category:'Database',         feature:'Managed SQL',                 aws:'RDS',                  azure:'Azure SQL',              gcp:'Cloud SQL'            },
  { category:'Database',         feature:'NoSQL',                       aws:'DynamoDB',             azure:'Cosmos DB',              gcp:'Firestore/Bigtable'   },
  { category:'Database',         feature:'Data Warehouse',              aws:'Redshift',             azure:'Synapse Analytics',      gcp:'BigQuery'             },
  { category:'Networking',       feature:'Virtual Network',             aws:'VPC',                  azure:'VNet',                  gcp:'VPC'                  },
  { category:'Networking',       feature:'DNS Service',                 aws:'Route 53',             azure:'Azure DNS',              gcp:'Cloud DNS'            },
  { category:'Networking',       feature:'CDN',                        aws:'CloudFront',            azure:'Azure CDN',              gcp:'Cloud CDN'            },
  { category:'Networking',       feature:'Load Balancer',               aws:'ALB/NLB',              azure:'Application Gateway',   gcp:'Cloud Load Balancing' },
  { category:'AI / ML',          feature:'ML Platform',                aws:'SageMaker',             azure:'Azure ML',               gcp:'Vertex AI'            },
  { category:'AI / ML',          feature:'Generative AI',              aws:'Bedrock',               azure:'Azure OpenAI',           gcp:'Gemini (Vertex)'      },
  { category:'DevOps / CI-CD',   feature:'Managed Kubernetes',         aws:'EKS',                  azure:'AKS',                   gcp:'GKE Autopilot'        },
  { category:'DevOps / CI-CD',   feature:'Registry',                  aws:'ECR',                   azure:'Container Registry',     gcp:'Artifact Registry'    },
  { category:'DevOps / CI-CD',   feature:'Infrastructure as Code',     aws:'CloudFormation / CDK', azure:'ARM / Bicep',            gcp:'Deployment Manager'   },
];

const SECURITY_GOVERNANCE_MATRIX = [
  { feature: 'Identity & Access Mgmt', aws: 'AWS IAM (Roles, Policies, Access Analyzer, Identity Center SSO)', azure: 'Microsoft Entra ID (RBAC, PIM, Conditional Access, Directory)', gcp: 'Cloud IAM (Roles, Recommender, Workload Identity Federation)' },
  { feature: 'Secrets Management', aws: 'AWS Secrets Manager (Key rotation, VPC private endpoints)', azure: 'Azure Key Vault (Secrets & certificates hosting, soft-delete)', gcp: 'HashiCorp Vault / Secret Manager (Dynamic credentials, version control)' },
  { feature: 'HSM Key Management', aws: 'AWS KMS (Symmetric/Asymmetric CMKs, FIPS 140-2 Level 3 HSMs)', azure: 'Azure Key Vault / Managed HSM (FIPS 140-2 Level 3 dedicated hardware)', gcp: 'Cloud KMS (CMEK, CSEK keys, FIPS 140-2 Level 3 hardware)' },
  { feature: 'Threat Detection', aws: 'Amazon GuardDuty (Continuous VPC, DNS, CloudTrail threat scanning)', azure: 'Microsoft Defender for Cloud (Server, database, storage security alerts)', gcp: 'Security Command Center Premium (Threat indicators, misconfiguration alerts)' },
  { feature: 'Cloud Native SIEM', aws: 'AWS Security Hub (Compliance aggregations, event router)', azure: 'Microsoft Sentinel (Cloud-native SIEM/SOAR security analytics)', gcp: 'Google Chronicle Security (Log correlation, massive ingest analysis)' },
  { feature: 'WAF & DDoS Shield', aws: 'AWS WAF & AWS Shield Advanced (L3/L4/L7 DDoS protection)', azure: 'Azure WAF & Azure DDoS Protection (Regional edge network filtering)', gcp: 'Google Cloud Armor (WAF filters, adaptive rate limits, Layer 7 protection)' },
  { feature: 'Audit Logging & Trails', aws: 'AWS CloudTrail (Multi-region API logging, log file validation)', azure: 'Azure Monitor Activity Logs (Operation audits, diagnostic logs)', gcp: 'Cloud Audit Logs (Admin Activity, System Event, Data Access logs)' },
  { feature: 'Compliance & Policy', aws: 'AWS Config (Continuous rule checks, auto-remediation triggers)', azure: 'Azure Policy (Regulatory compliance controls, resource enforcement)', gcp: 'GCP Organization Policies (Hierarchical governance constraints)' }
];

const COMPUTE_SECURITY_MATRIX = [
  { feature: 'Hypervisor Isolation', aws: 'AWS Nitro System (Hardware-enforced virtual card isolation, no root login)', azure: 'Azure Hyper-V Hypervisor (Nested virtualization boundaries, secure boot)', gcp: 'GCP Shielded VMs / gVisor (KVM isolation boundaries, secure boot options)' },
  { feature: 'Confidential Computing', aws: 'AWS Nitro Enclaves (Isolated CPU/Memory enclaves, cryptographic attestation)', azure: 'Azure Confidential VMs (AMD SEV-SNP or Intel SGX hardware memory encryption)', gcp: 'GCP Confidential VMs (AMD SEV hardware-encrypted memory keys)' },
  { feature: 'Workload Identity', aws: 'IAM Roles for EC2 Instances (Instance Profiles, temporary metadata credentials)', azure: 'Azure Managed Identities (System-assigned or User-assigned token controls)', gcp: 'GCP Service Accounts (Compute Engine instance metadata tokens)' },
  { feature: 'Container Security', aws: 'AWS EKS IRSA (IAM Roles for Service Accounts, VPC CNI network security)', azure: 'Azure AKS Workload Identity (OIDC federation to Entra ID, Azure CNI)', gcp: 'GCP GKE Workload Identity (Kubernetes service accounts mapped to IAM)' },
  { feature: 'Serverless Sandbox', aws: 'AWS Lambda (MicroVM Firecracker sandboxing, isolated execution namespaces)', azure: 'Azure Functions (App Service Sandbox, isolated hosting processes)', gcp: 'GCP Cloud Run (gVisor sandboxed container isolation boundary)' }
];

const STORAGE_SECURITY_MATRIX = [
  { feature: 'Default Data Encryption', aws: 'Forced SSE-S3 / SSE-KMS encryption by default on S3 and EBS volumes', azure: 'Azure Storage Service Encryption (SSE) forced automatically on all accounts', gcp: 'Google Cloud Storage automatically encrypted at rest (Google-managed CMEK)' },
  { feature: 'HSM Trust Level', aws: 'AWS KMS Key Management (FIPS 140-2 Level 3 validated hardware HSMs)', azure: 'Azure Key Vault Managed HSM (FIPS 140-2 Level 3 validated hardware HSMs)', gcp: 'GCP Cloud KMS (FIPS 140-2 Level 3 validated hardware HSMs)' },
  { feature: 'Access Boundary Control', aws: 'S3 Bucket Policies, IAM permissions, and Global Block Public Access', azure: 'Azure Blob RBAC permissions, Access Keys, and Shared Access Signatures', gcp: 'GCP GCS IAM bindings, ACL rules, and Uniform Bucket-Level Access' },
  { feature: 'Object Locks & WORM', aws: 'S3 Object Lock (Compliance/Governance mode write-once-read-many)', azure: 'Azure Immutable Blob Storage (Legal holds and time-based retention policies)', gcp: 'GCP Cloud Storage Object Retention Lock (WORM enforcement policies)' },
  { feature: 'Exfiltration Protection', aws: 'VPC Gateway Endpoints, Endpoint Access Policies, private routing', azure: 'Azure Service Endpoints, Private Endpoints, and Private Link', gcp: 'GCP VPC Service Controls (Security perimeters around storage APIs)' }
];

window.ALERTS_DATA = ALERTS_DATA;
window.PLAYBOOKS = PLAYBOOKS;
window.FORENSICS_TOPICS = FORENSICS_TOPICS;
window.COMMUNICATION_TEMPLATES = COMMUNICATION_TEMPLATES;
window.CLOUD_QUICK_WINS = quickWins;
window.CLOUD_LENSES = archLenses;
window.CLOUD_DEEP_CHECKS = deepChecks;
window.CLOUD_GENERAL_MAPPING = GENERAL_MAPPING;
window.CLOUD_SECURITY_MATRIX = SECURITY_GOVERNANCE_MATRIX;
window.CLOUD_COMPUTE_MATRIX = COMPUTE_SECURITY_MATRIX;
window.CLOUD_STORAGE_MATRIX = STORAGE_SECURITY_MATRIX;
window.daysAgo = daysAgo;
})();
