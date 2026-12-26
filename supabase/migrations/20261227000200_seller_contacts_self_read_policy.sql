create policy "Sellers can read their own public contacts"
on public.seller_public_contacts
for select
to authenticated
using (
  seller_id = (select auth.uid())
  and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
);