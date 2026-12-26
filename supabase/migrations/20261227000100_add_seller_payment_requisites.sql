alter table public.seller_public_contacts
  add column if not exists alif_number text not null default '',
  add column if not exists dc_number text not null default '';

alter table public.seller_public_contacts
  drop constraint if exists seller_public_contacts_alif_number_length,
  add constraint seller_public_contacts_alif_number_length check (char_length(alif_number) <= 40),
  drop constraint if exists seller_public_contacts_dc_number_length,
  add constraint seller_public_contacts_dc_number_length check (char_length(dc_number) <= 40);

create policy "Sellers can read their own public contacts"
on public.seller_public_contacts
for select
to authenticated
using (
  seller_id = (select auth.uid())
  and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
);