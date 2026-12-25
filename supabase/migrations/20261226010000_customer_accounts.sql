-- Customer accounts: associate only newly placed authenticated orders with their owner.
alter table public.orders
  add column if not exists customer_id uuid references auth.users(id) on delete set null;

-- Keep guest checkout public, but prevent a guest from assigning an order to another account.
drop policy if exists "Public can create orders" on public.orders;
create policy "Guests and customers can create orders"
on public.orders for insert to anon, authenticated
with check (
  customer_id is null
  or (auth.uid() is not null and customer_id = (select auth.uid()))
);

-- Customers can read only orders explicitly linked to their authenticated account.
create policy "Customers can read their own orders"
on public.orders for select to authenticated
using (customer_id = (select auth.uid()));
