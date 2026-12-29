# Juice Shop Penetration Testing Notes

## Testing Notes

### Phase 1: Reconnaissance

<ol type="A">

#### <li>WHOIS Lookup</li>

**Target:** `demo.owasp-juice.shop`

**Command:**

```bash
curl -sL "https://rdap.org/domain/owasp-juice.shop" | jq
```

```bash
curl -sL "https://rdap.org/domain/owasp-juice.shop" | jq '{
  domain: .ldhName,
  status: .status,
  events: .events,
  nameservers: [.nameservers[].ldhName],
  dnssec: .secureDNS.delegationSigned,
  registrar: [.entities[] | select(.roles[] == "registrar") | .vcardArray[1][] | select(.[0] == "fn") | .[3]]
}'
```

**Key Findings:**

| Record | Result |
|---|---|
| Registered Domain | owasp-juice.shop |
| Registry | GMO Registry, Inc. |
| Registrar | CRONON GmbH |
| Registry Domain ID | DO2909101-GMO |
| Registration Date | 2017-11-20 |
| Expiration Date | 2027-11-20 |
| Last Changed | 2026-12-13 |
| Domain Status | Active, Auto Renew Period |
| Name Servers | docks10.rzone.de, shades01.rzone.de |
| DNSSEC | No signed delegation |
| Registrant | Not disclosed |


#### <li>DNS Enumeration</li>

**Target:** `demo.owasp-juice.shop`

**Commands:**

```bash
dig demo.owasp-juice.shop A
dig demo.owasp-juice.shop AAAA
dig demo.owasp-juice.shop SOA
dig demo.owasp-juice.shop NS
dig demo.owasp-juice.shop MX
dig -x 81.169.145.156
dig owasp-juice.shop TXT
dig owasp-juice.shop NS
dig owasp-juice.shop MX
```

**Key Findings:**

| Record | Result |
|---|---|
| A | 81.169.145.156 |
| AAAA | 2a01:238:20a:202:1156:: |
| CNAME | No record found |
| SOA | Parent DNS zone: owasp-juice.shop (docks10.rzone.de) |
| NS | No subdomain-specific record found |
| MX | smtpin.rzone.de (Priority: 5) |
| TXT | No subdomain-specific record found |
| PTR | w9c.rzone.de |
| Parent Domain NS | docks10.rzone.de, shades01.rzone.de |
| Parent Domain MX | smtpin.rzone.de (Priority: 5) |
| Parent Domain TXT | Keybase site verification record identified |



#### <li>Subdomain Enumeration</li>

**Target Domain:** `demo.owasp-juice.shop`

**Tool:** Subfinder

**Command:**

```bash
subfinder -d demo.owasp-juice.shop -silent
```

**Key Findings:**

| Attribute | Result |
|---|---|
| Tool | Subfinder |
| Target | demo.owasp-juice.shop |
| Target Subdomains Discovered | 1 |
| Parent Domain | owasp-juice.shop |
| Total Subdomains Discovered | 26 |
| DNS Resolution Status | Not yet verified |

**Discovered Subdomains:**

| Category | Subdomains (Relative to owasp-juice.shop) |
|---|---|
| Demo | demo, demo7, www.demo |
| Potential Development / Testing | staging, preview, www.preview, ci |
| Mail Services | mail, autoconfig |
| Documentation / Learning | help, www.help, ebook, leanpub, slides, pwning, www.pwning, howto-llm, intro |
| Workshop | chennai-workshop |
| Other | www, stats, multi-juicer, sponsor, mj, mj26, mj26opo |

**Note:** Subdomains were discovered through passive
enumeration. Their availability and functionality have
not yet been verified. Categories are inferred from
subdomain names.


#### <li>DNS Zone Transfer (AXFR)</li>

**Target Zone:** `owasp-juice.shop`

**Command:**

```bash
 dig AXFR  owasp-juice.shop @shades01.rzone.de.
```

```bash
 dig AXFR  owasp-juice.shop @docks10.rzone.de
```

**Key Findings:**

| Name Server | AXFR Result |
|---|---|
| shades01.rzone.de | Transfer failed |
| docks10.rzone.de | Transfer failed |

**Conclusion:** 

DNS zone transfer attempts failed against both authoritative name servers. No unauthorized DNS zone transfer was identified.


#### <li>Virtual Host Enumeration</li>

**Target IP:** `81.169.145.156`

**Method:** Reverse IP Lookup 

**Key Findings:**

| Attribute | Result |
|---|---|
| Target IP | 81.169.145.156 |
| Reverse DNS (PTR) | w9c.rzone.de |
| Associated Domains Reported | 112,133 |
| Results Displayed | First 500 |
| Hosting Type | Likely shared hosting infrastructure |
| DNS Data | Includes historical DNS records |

**Conclusion:** The reverse IP lookup indicates that the target IP is likely part of a shared hosting infrastructure.
Associated domains may belong to unrelated organizations and are not considered within the testing scope.

**VHost Enumeration**

**Status:** Skipped

**Reason:** The target IP appears to belong to shared hosting infrastructure. Virtual host enumeration may identify unrelated third-party assets outside the authorized testing scope.


#### <li>Certificate Transparency (CT) Logs</li>

**Target Domain:** `owasp-juice.shop`

**Source:** crt.sh

**Command:**

```bash
curl -s "https://crt.sh/?q=%25.owasp-juice.shop&output=json" \
  | jq -r '.[].name_value' \
  | sort -u
```

**Key Findings:**

| Attribute | Result |
|---|---|
| Data Source | crt.sh (Certificate Transparency Logs) |
| Target Domain | owasp-juice.shop |
| Domain Identified | owasp-juice.shop |
| Wildcard Certificate Name | *.owasp-juice.shop |
| Additional Subdomains | None identified |

**Conclusion:** Certificate Transparency log enumeration revealed the registered domain and a wildcard certificate
name. No additional individual subdomains were identified.


#### <li>Host and Service Fingerprinting</li>

**Target:** `demo.owasp-juice.shop`  
**Target IP:** `81.169.145.156`  
**Tool:** Nmap 7.993

**Command:**

```bash
sudo nmap 81.169.145.156 -sV -O
```

**Key Findings:**

| Port | State | Service | Version / Product |
|---|---|---|---|
| 21/tcp | Open | tcpwrapped | Unknown |
| 80/tcp | Open | HTTP | BigIP |
| 443/tcp | Open | HTTPS | Apache/2.4.72 (Unix) |
| 8080/tcp | Open | HTTP Proxy | BigIP |

| Attribute | Result |
|---|---|
| Target IP | 81.169.145.156 |
| Hostname | w9c.rzone.de |
| Host Status | Up |
| Open TCP Ports | 4 |
| Filtered TCP Ports | 996 |
| OS Detection | Inconclusive |
| Potential Load Balancer | F5 BIG-IP |

**Conclusion:** Four open TCP ports were identified. Service detection indicates the potential presence of
BIG-IP infrastructure and an Apache HTTPS service. OS detection was inconclusive due to the absence of a closed TCP port.

**Command:**
```bash
nikto -h 81.169.145.156 -p 443 -ssl 
```

**Key Findings:**

| Attribute | Result |
|---|---|
| Target IP | 81.169.145.156 |
| Target Port | 443 |
| Connection Status | Failed |
| Failure Cause | Undetermined |
| Scan Status | Inconclusive |
| Vulnerabilities | Not assessed |


#### <li>Web Application Firewall (WAF) Detection</li>

**Target:** `https://demo.owasp-juice.shop`

**Tool:** WAFW00F v2.4.2

**Command:**

```bash
wafw00f demo.owasp-juice.shop
```

**Key Findings:**

| Attribute | Result |
|---|---|
| Tool | WAFW00F v2.4.2 |
| Target | https://demo.owasp-juice.shop |
| Detection Method | Generic Detection |
| WAF Detection | No WAF detected |
| WAF Vendor / Product | Not identified |
| Number of Requests | 7 |

**Conclusion:** No Web Application Firewall (WAF) was detected by WAFW00F. However, this does not conclusively establish the absence of a WAF.



#### <li>HTTPS Certificate and Response Header Inspection</li>

**Target:** `demo.owasp-juice.shop`

**Commands:**

```bash
# Inspect HTTPS response headers using the IP address
curl -I https://81.169.145.156:443/
curl -k -I https://81.169.145.156:443/

# Inspect HTTPS response headers using the domain name
curl -vI https://demo.owasp-juice.shop/

# Override DNS resolution while preserving SNI
curl -vI --resolve demo.owasp-juice.shop:443:81.169.145.156 \
  https://demo.owasp-juice.shop/

# Test TLS handshake without SNI
openssl s_client -connect 81.169.145.156:443

# Test TLS handshake with SNI
openssl s_client -connect 81.169.145.156:443 \
  -servername demo.owasp-juice.shop
```

**Observations:**

- Direct IP access without domain-based SNI resulted in a TLS handshake failure.
- TLS handshake succeeded when the correct SNI was provided.
- TLS Version: TLS 1.3
- Certificate: `*.owasp-juice.shop`
- Certificate Authority: Sectigo
- HTTP Protocol: HTTP/2
- Observed Server Headers:
  - `Apache/2.4.72 (Unix)`
  - `Heroku`
- Observed Via Header: `1.1 heroku-router`
- HTTP Status: `503 Service Unavailable`


**Conclusion:**

The TLS handshake tests confirmed SNI-dependent behavior. Certificate and HTTP response inspection identified Apache and Heroku server signatures, suggesting a possible reverse proxy architecture.

Application-specific response headers and security configurations could not be assessed because valid HTTP requests consistently returned HTTP 503 Service Unavailable. The internal infrastructure architecture remains unverified.


#### <li>Crawling</li>

| Step | Method                         | Results |
| ---- | ------------------------------ | ------- |
| 1    | Manual Crawling                |         |
| 2    | OWASP ZAP Spider + AJAX Spider |  Done   |
| 3    | Burp Suite Crawling            |         |

| Step | Crawling Method           | Authentication  | Results |
| ---- | ------------------------- | --------------- | ------- |
| 1    | ZAP Spider                | Unauthenticated |  Done   |
| 2    | ZAP AJAX Spider           | Unauthenticated |  Done   |
| 3    | ZAP Spider                | Authenticated   |  Done   |
| 4    | ZAP AJAX Spider           | Authenticated   |  Done   |

##### Burp Suite Crawling

| Step | Crawling Method | Authentication  | Status  |
| ---- | --------------- | --------------- | ------- |
| 1    | Manual          | Unauthenticated | Pending |
| 2    | Manual          | Authenticated   | Pending |
| 3    | Automated       | Unauthenticated | Pending |
| 4    | Automated       | Authenticated   | Pending |

#### Endpoint Extraction & Consolidation

| Step | Task                             | Status  |
| ---- | -------------------------------- | ------- |
| 1    | Export ZAP Crawling Results      | Done    |
| 2    | Extract ZAP Endpoints            | Done    |
| 3    | Initial Cleaning & Deduplication | Done    |
| 4    | Export Burp Suite Results        | Pending |
| 5    | Merge & Compare Endpoints        | Pending |
| 6    | Endpoint Validation              | Pending |
| 7    | Final Endpoint Inventory         | Pending |

</ol>


---

## Phase 2: Application Mapping
### Business Modules
### User Roles
### Business Workflows
### Endpoint Inventory

## Phase 3: Enumeration & Fuzzing
### Directory & Content Discovery
### Parameter Enumeration
### HTTP Method Assessment
### Response Analysis

## Phase 4: Authentication & Authorization
### Authentication
### Session Management
### Access Control

## Phase 5: Input Validation & Injection
### Input Validation
### SQL Injection
### NoSQL Injection
### Cross-Site Scripting
### Other Injection Types

## Phase 6: Business Logic Testing
### Business Rule Validation
### Workflow Integrity
### Transaction Integrity

## Phase 7: Validation & Reporting
### Vulnerability Validation
### Root Cause Analysis
### Risk Assessment
### Evidence Collection
### Reporting