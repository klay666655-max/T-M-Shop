-- Multi-vendor seller accounts with owner-controlled publishing.
alter table public.products
  add column if not exists owner_id uuid references auth.users(id) on delete set null,
  add column if not exists approval_status text not null default 'approved';

alter table public.products drop constraint if exists products_approval_status_check;
alter table public.products add constraint products_approval_status_check
  check (approval_status in ('pending','approved','rejected'));

-- Promote the existing store administrator to the immutable owner role.
update auth.users
set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role','owner')
where email = 'klay666655@gmail.com';

alter table public.products enable row level security;
drop policy if exists "Public can read products" on public.products;
drop policy if exists "Only admins can insert products" on public.products;
drop policy if exists "Only admins can update products" on public.products;
drop policy if exists "Only admins can delete products" on public.products;

create policy "Public can read approved products"
on public.products for select to anon, authenticated
using (approval_status = 'approved');

create policy "Sellers can read their own products"
on public.products for select to authenticated
using (owner_id = (select auth.uid()) and (auth.jwt()->'app_metadata'->>'role') = 'admin');

create policy "Owner can read all products"
on public.products for select to authenticated
using ((auth.jwt()->'app_metadata'->>'role') = 'owner');

create policy "Sellers can add their own products for review"
on public.products for insert to authenticated
with check (
  (auth.jwt()->'app_metadata'->>'role') = 'admin'
  and owner_id = (select auth.uid())
  and approval_status = 'pending'
);

create policy "Sellers can update their own products pending review"
on public.products for update to authenticated
using (
  (auth.jwt()->'app_metadata'->>'role') = 'admin'
  and owner_id = (select auth.uid())
)
with check (
  (auth.jwt()->'app_metadata'->>'role') = 'admin'
  and owner_id = (select auth.uid())
  and approval_status = 'pending'
);

create policy "Sellers can delete their own products"
on public.products for delete to authenticated
using (
  (auth.jwt()->'app_metadata'->>'role') = 'admin'
  and owner_id = (select auth.uid())
);

create policy "Owner manages all products"
on public.products for all to authenticated
using ((auth.jwt()->'app_metadata'->>'role') = 'owner')
with check ((auth.jwt()->'app_metadata'->>'role') = 'owner');

-- Only the owner sees and changes all customer orders.
drop policy if exists "Admins can read orders" on public.orders;
drop policy if exists "Admins can update orders" on public.orders;
create policy "Owner can read orders"
on public.orders for select to authenticated
using ((auth.jwt()->'app_metadata'->>'role') = 'owner');
create policy "Owner can update orders"
on public.orders for update to authenticated
using ((auth.jwt()->'app_metadata'->>'role') = 'owner')
with check ((auth.jwt()->'app_metadata'->>'role') = 'owner');

-- Product images: public reads, sellers upload only into their own UID folder.
drop policy if exists "Only admins can upload product images" on storage.objects;
drop policy if exists "Only admins can update product images" on storage.objects;
drop policy if exists "Only admins can delete product images" on storage.objects;

create policy "Owner and sellers upload product images"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'product-images'
  and (
    (auth.jwt()->'app_metadata'->>'role') = 'owner'
    or (
      (auth.jwt()->'app_metadata'->>'role') = 'admin'
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
  )
);

create policy "Owner and sellers update product images"
on storage.objects for update to authenticated
using (
  bucket_id = 'product-images'
  and (
    (auth.jwt()->'app_metadata'->>'role') = 'owner'
    or (
      (auth.jwt()->'app_metadata'->>'role') = 'admin'
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
  )
)
with check (
  bucket_id = 'product-images'
  and (
    (auth.jwt()->'app_metadata'->>'role') = 'owner'
    or (
      (auth.jwt()->'app_metadata'->>'role') = 'admin'
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
  )
);

create policy "Owner and sellers delete product images"
on storage.objects for delete to authenticated
using (
  bucket_id = 'product-images'
  and (
    (auth.jwt()->'app_metadata'->>'role') = 'owner'
    or (
      (auth.jwt()->'app_metadata'->>'role') = 'admin'
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
  )
);

-- Product-import drafts remain owner-only; sellers publish through the review queue.
drop policy if exists "Admins manage import drafts" on public.import_drafts;
create policy "Owner manages import drafts"
on public.import_drafts for all to authenticated
using ((auth.jwt()->'app_metadata'->>'role') = 'owner')
with check ((auth.jwt()->'app_metadata'->>'role') = 'owner');
