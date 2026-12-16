-- Права доступа к календарю в Supabase.
-- Запускать в Supabase: SQL Editor -> New query.
--
-- Перед запуском:
--   1. Сделайте резервную копию календаря (кнопка экспорта на сайте).
--   2. Впишите ниже email администраторов. НЕ сохраняйте настоящие адреса
--      в этом файле в репозитории: он публичный.
--   3. Посмотрите и сохраните текущие политики, скрипт заменит политики calendar_store:
--        select * from pg_policies where tablename in ('calendar_store', 'objects');
--
-- Отдельно, в настройках Supabase Auth: отключите самостоятельную регистрацию
-- (Allow new users to sign up).
--
-- Всё выполняется одной транзакцией: при любой ошибке ничего не изменится.

begin;

-- 1. Список тех, кому можно работать с календарём
create table if not exists public.allowed_users (
    user_id uuid primary key references auth.users (id) on delete cascade
);
alter table public.allowed_users enable row level security;
revoke all on public.allowed_users from anon, authenticated;
grant select on public.allowed_users to authenticated;

-- Пользователь видит только свою строку. Без этой политики проверки ниже
-- всегда возвращали бы «нельзя», и доступ потеряли бы все.
drop policy if exists "see own row" on public.allowed_users;
create policy "see own row" on public.allowed_users
    for select to authenticated
    using (user_id = (select auth.uid()));

insert into public.allowed_users (user_id)
select id from auth.users
where lower(email) in (
    'admin1@example.com',   -- <- замените на настоящие адреса (строчными буквами)
    'admin2@example.com'
)
on conflict do nothing;

do $$
begin
    if not exists (select 1 from public.allowed_users) then
        raise exception 'Список администраторов пуст: проверьте email выше';
    end if;
end $$;

-- 2. Таблица календаря: старые политики убираем, потому что разрешающие
--    политики складываются через ИЛИ, и одна лишняя открыла бы доступ
alter table public.calendar_store enable row level security;

do $$
declare p record;
begin
    for p in select policyname from pg_policies
             where schemaname = 'public' and tablename = 'calendar_store'
    loop
        execute format('drop policy %I on public.calendar_store', p.policyname);
    end loop;
end $$;

revoke all on public.calendar_store from anon;
grant select, insert, update on public.calendar_store to authenticated;

create policy "admins read" on public.calendar_store
    for select to authenticated
    using (exists (select 1 from public.allowed_users where user_id = (select auth.uid())));

create policy "admins insert" on public.calendar_store
    for insert to authenticated
    with check (exists (select 1 from public.allowed_users where user_id = (select auth.uid())));

create policy "admins update" on public.calendar_store
    for update to authenticated
    using (exists (select 1 from public.allowed_users where user_id = (select auth.uid())))
    with check (exists (select 1 from public.allowed_users where user_id = (select auth.uid())));

-- 3. Картинки шапки. Сами картинки остаются доступны по прямой ссылке (bucket публичный),
--    но загружать, менять и удалять их смогут только администраторы.
drop policy if exists "calendar images: admins" on storage.objects;
create policy "calendar images: admins" on storage.objects
    for all to authenticated
    using (
        bucket_id = 'calendar-images'
        and exists (select 1 from public.allowed_users where user_id = (select auth.uid()))
    )
    with check (
        bucket_id = 'calendar-images'
        and exists (select 1 from public.allowed_users where user_id = (select auth.uid()))
    );

-- Ограничивающие политики действуют поверх любых старых разрешающих.
-- Другие bucket'ы они не затрагивают.
drop policy if exists "calendar images: no anon" on storage.objects;
create policy "calendar images: no anon" on storage.objects
    as restrictive for all to anon
    using (bucket_id <> 'calendar-images')
    with check (bucket_id <> 'calendar-images');

drop policy if exists "calendar images: only admins" on storage.objects;
create policy "calendar images: only admins" on storage.objects
    as restrictive for all to authenticated
    using (
        bucket_id <> 'calendar-images'
        or exists (select 1 from public.allowed_users where user_id = (select auth.uid()))
    )
    with check (
        bucket_id <> 'calendar-images'
        or exists (select 1 from public.allowed_users where user_id = (select auth.uid()))
    );

-- Тип и размер файлов проверяет сам сервер
update storage.buckets
set file_size_limit = 10485760,
    allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp', 'image/gif']
where id = 'calendar-images';

commit;

-- Проверка: в списке должны быть только нужные люди
select u.email from public.allowed_users a join auth.users u on u.id = a.user_id;
