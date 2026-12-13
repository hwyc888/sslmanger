# ACME integration acceptance

SSLGuard's ACME integration is exercised end-to-end against Pebble, the Let's Encrypt-maintained ACME test server. Pebble is a test-only CA and must never be used for production certificates.

The CI test performs real ACME account registration, HTTP-01 challenge publication and validation, certificate issuance, encrypted account/private-key persistence, renewal, and certificate-version snapshot verification.

## Run locally (Linux with Docker)

The HTTP-01 provider and Pebble validation server use port 5002. The test domain is mapped to the Docker host gateway so Pebble's validation container can reach the challenge responder running on the host.

~~~bash
docker run -d --name pebble \
  -p 14000:14000 -p 15000:15000 \
  --add-host=sslguard-pebble.example.test:host-gateway \
  -e PEBBLE_VA_NOSLEEP=1 \
  -e PEBBLE_AUTHZREUSE=0 \
  -e PEBBLE_WFE_NONCEREJECT=0 \
  ghcr.io/letsencrypt/pebble:latest

for attempt in $(seq 1 30); do
  curl --fail --silent --show-error --insecure https://localhost:14000/dir >/dev/null && break
  sleep 1
done

docker cp pebble:/test/certs/pebble.minica.pem ./pebble.minica.pem
SSL_CERT_FILE="$PWD/pebble.minica.pem" \
SSLGUARD_TEST_ACME_DIRECTORY_URL=https://localhost:14000/dir \
go test -tags pebble_integration ./internal/acme -run TestIssueAndRenewAgainstPebble -count=1 -v

docker rm -f pebble
rm -f ./pebble.minica.pem
~~~

The Pebble root is trusted only by the test process through `SSL_CERT_FILE`; it is not installed into the machine-wide trust store. The ACME directory override is an unexported test seam and is not configurable through the production API.

## What this does not prove

Pebble verifies RFC 8555 client behavior and the local HTTP-01 challenge path, but it is not Let's Encrypt production. It does not validate a user-owned public domain, public DNS propagation, inbound firewall/NAT, CA rate limits, production chain policy, or commercial CA account integration. Those require a controlled staging or production acceptance using an authorized domain and CA account.

## External Account Binding (EAB)

A second CI profile starts Pebble with mandatory External Account Binding and a known test Key ID/HMAC pair. It runs the same HTTP-01 issuance and renewal flow, proving that SSLGuard can register an ACME account with EAB credentials and then reuse the persisted account for renewal without resubmitting the EAB secret.

The EAB values are public test fixtures from Pebble's test configuration. Never use them with a production CA. Real commercial CA account onboarding still requires provider-issued EAB credentials and an authorized account.
