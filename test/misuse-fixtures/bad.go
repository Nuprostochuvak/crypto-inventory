package main
import "crypto/tls"
var cfg = &tls.Config{InsecureSkipVerify: true}
var dk = pbkdf2.Key(pw, salt, 4096, 32, sha256.New)
func f() { jwt.NewParser().ParseUnverified(tok, claims) }
