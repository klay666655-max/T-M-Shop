create index if not exists seller_subscription_payments_confirmed_by_idx
  on public.seller_subscription_payments(confirmed_by);

drop policy if exists "Sellers can read own subscription" on public.seller_subscriptions;
create policy "Sellers can read own subscription" on public.seller_subscriptions
  for select to authenticated
  using (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');
drop policy if exists "Owner manages seller subscriptions" on public.seller_subscriptions;
create policy "Owner manages seller subscriptions" on public.seller_subscriptions
  for all to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'owner')
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'owner');

drop policy if exists "Sellers read own subscription payments" on public.seller_subscription_payments;
create policy "Sellers read own subscription payments" on public.seller_subscription_payments
  for select to authenticated
  using (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');
drop policy if exists "Sellers request own subscription payments" on public.seller_subscription_payments;
create policy "Sellers request own subscription payments" on public.seller_subscription_payments
  for insert to authenticated
  with check (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and status = 'pending' and confirmed_at is null and confirmed_by is null and amount = plan_months * 30);
drop policy if exists "Owner manages seller subscription payments" on public.seller_subscription_payments;
create policy "Owner manages seller subscription payments" on public.seller_subscription_payments
  for all to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'owner')
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'owner');

drop policy if exists "Sellers can read their own products" on public.products;
create policy "Sellers can read their own products" on public.products for select to authenticated
  using (owner_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can add their own products for review" on public.products;
create policy "Sellers can add their own products for review" on public.products for insert to authenticated
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and approval_status = 'pending' and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can update their own products for review" on public.products;
create policy "Sellers can update their own products for review" on public.products for update to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()))
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and approval_status = 'pending' and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can delete their own products" on public.products;
create policy "Sellers can delete their own products" on public.products for delete to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));

drop policy if exists "Sellers can read their own public contacts" on public.seller_public_contacts;
create policy "Sellers can read their own public contacts" on public.seller_public_contacts for select to authenticated
  using (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can insert their own public contacts" on public.seller_public_contacts;
create policy "Sellers can insert their own public contacts" on public.seller_public_contacts for insert to authenticated
  with check (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can update their own public contacts" on public.seller_public_contacts;
create policy "Sellers can update their own public contacts" on public.seller_public_contacts for update to authenticated
  using (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()))
  with check (seller_id = (select auth.uid()) and ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
