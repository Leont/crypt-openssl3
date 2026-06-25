package Crypt::OpenSSL3::X509::Name;

use strict;
use warnings;

use Crypt::OpenSSL3;

1;

# ABSTRACT: A name in a X509 certificate

=method new

=method add_entry

=method add_entry_by_NID

=method add_entry_by_OBJ

=method add_entry_by_txt

=method cmp

=method decode_der

=method delete_entry

=method digest

=method dup

=method encode_der

=method entry_count

=method get_entry

=method get_index_by_NID

=method get_index_by_OBJ

=method hash

=method oneline

=method print
