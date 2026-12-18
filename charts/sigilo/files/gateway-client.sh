#!/bin/sh
set -eu
umask 077
cd /run/sigilo-gateway-client
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
    -subj '/CN=Sigilo Gateway' -keyout client.key -out client.csr 2>/dev/null
printf '%s\n' 'extendedKeyUsage=clientAuth' 'subjectAltName=URI:spiffe://sigilo.test/gateway' > client.ext
openssl x509 -req -in client.csr -days 365 -CA /run/sigilo-client-ca/ca.crt \
    -CAkey /run/sigilo-client-ca/ca.key -extfile client.ext -out client.crt 2>/dev/null
chmod 0440 client.key client.crt
