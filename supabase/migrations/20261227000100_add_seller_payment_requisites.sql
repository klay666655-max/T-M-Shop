alter table public.seller_public_contacts
  add column if not exists alif_number text not null default '',
  add column if not exists dc_number text not null default '';

alter table public.seller_public_contacts
  drop constraint if exists seller_public_contacts_alif_number_length,
  add constraint seller_public_contacts_alif_number_length check (char_length(alif_number) <= 40),
  drop constraint if exists seller_public_contacts_dc_number_length,
  add constraint seller_public_contacts_dc_number_length check (char_length(dc_number) <= 40);