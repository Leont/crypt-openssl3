package Crypt::OpenSSL3::X509::Request;

use strict;
use warnings;

1;

# ABSTRACT: A X509 / PKCS10 certificate signing request


=method new

=method add_attr

=method add_attr_by_NID

=method add_attr_by_OBJ

=method add_attr_by_txt

=method add_extensions

=method add_extensions_nid

=method check_private_key

=method decode_der

=method delete_attr

=method digest

=method dup

=method encode_der

=method encode_der_tbs

=method get_X509_pubkey

=method get_attr

=method get_attr_by_NID

=method get_attr_by_OBJ

=method get_attr_count

=method get_extensions

=method get_distinguishing_id

=method get_pubkey

=method get_signature

=method get_signature_nid

=method get_subject_name

=method get_version

=method read_der

=method read_pem

=method set_distinguishing_id

=method set_pubkey

=method set_signature

=method set_signature_algo

=method set_subject_name

=method set_version

=method sign

=method sign_ctx

=method verify

=method write_der

=method write_pem
