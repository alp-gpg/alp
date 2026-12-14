#!/bin/bash
exec $HOME/e2e/bin/mailpit --listen 127.0.0.1:8025 --smtp 127.0.0.1:1025 --smtp-auth-accept-any --smtp-auth-allow-insecure --pop3 127.0.0.1:1110 --pop3-tls-cert $HOME/e2e/pop3.crt --pop3-tls-key $HOME/e2e/pop3.key --pop3-auth-file $HOME/e2e/pop3-users --database $HOME/e2e/mailpit.db
