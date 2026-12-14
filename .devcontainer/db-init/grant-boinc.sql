-- make_project creates (and drops) the project database, so the development
-- account needs global privileges, as on a single-host server.
GRANT ALL PRIVILEGES ON *.* TO 'boinc'@'%';
