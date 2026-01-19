# Generate CA private Key and Certificate for the tpm
These keys will be used by the swtpm_setup tool to generate the TPM EK keys.
The CA private key is generated using the following command:
```bash
openssl genrsa -out TpmStuff.key 2048
openssl req -x509 -new -key TpmStuff.key -days 3650 -out TpmStuff.cert -config ca_config.cnf
chmod 644 TpmStuff.cert
chmod 600 TpmStuff.key
echo 1000 > certserial
```
read the certificate
```bash
openssl x509 -in TpmStuff.cert -text -noout
```
read the key
```bash
openssl rsa -in TpmStuff.key -check
```

```bash
swtpm_setup --tpmstate /var/lib/swtpm --create-ek-cert --create-platform-cert --tpm2 --overwrite 
```

```bash
 BUILD_TARGET=tests docker compose -f docker/sm-stack-docker-compose.yml run --rm iot-app pytest /tests
```