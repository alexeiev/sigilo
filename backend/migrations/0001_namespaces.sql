CREATE SCHEMA iam;
CREATE SCHEMA lifecycle;
CREATE SCHEMA audit;

REVOKE ALL ON SCHEMA control, iam, lifecycle, audit FROM PUBLIC;
