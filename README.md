# nginx

An [Ansible][ansible] role for installing and managing [nginx][nginx] servers.

[ansible]: http://www.ansible.com/
[nginx]: http://nginx.org/
[galaxy]: http://galaxyproject.org/

## Requirements

This role installs nginx from APT on Debian-based systems, the AppStream DNF repository on Enterprise Linux systems, or
pkgin on SmartOS. On Debian, Ubuntu, and Enterprise Linux (RHEL, Rocky, AlmaLinux, CentOS, and Oracle Linux), it can
instead install nginx from the [official nginx.org repository][nginx-packages]. Other systems and installation methods
are not supported.

Installing from nginx.org on Debian-based systems requires the `python3-debian` package on the managed host, for the
`ansible.builtin.deb822_repository` module.

[nginx-packages]: https://nginx.org/en/linux_packages.html

## Role Variables

All variables are optional.

### General Configuration

| name | default | description |
| --- | --- | --- |
| `nginx_source` | `os` | Where to install nginx from: `os` for the distribution's packages, or `nginx.org` for the official nginx.org repository (Debian, Ubuntu, and EL only, see [Installing from nginx.org](#installing-from-nginxorg)). |
| `nginx_org_channel` | `stable` | nginx.org repository to use when `nginx_source` is `nginx.org`: `stable` or `mainline`. |
| `nginx_extra_packages` | empty list | Additional packages to install on EL and Debian-based systems in the same transaction as nginx, such as dynamic modules. |
| `nginx_load_modules` | empty list | Dynamic modules to load, a list of dictionaries with keys `path` (relative to the modules directory, `/usr/lib64/nginx/modules` on EL and `/usr/lib/nginx/modules` on Debian-based systems, or absolute) and `order` (default `50`). Only used on EL, or with `nginx_source: nginx.org`. |
| `nginx_flavor` | `core` | nginx package to install (for choices, see the `nginx` metapackage providers for your Debian-based distribution, the value is the package name after `nginx-`). Ignored on RedHat- and pkgin-based distributions, and with `nginx_source: nginx.org`. |
| `nginx_servers` | empty list | A list of `server {}` (virtualhost) templates (relative to `nginx_server_src_dir`, file ending `.j2` is automatically added to list entries when searching). |
| `nginx_ssl_servers` | empty list | Like `nginx_servers`, but only installed if SSL is configured. |
| `nginx_conf_http` | undefined | Set arbitrary options in the `http {}` section of `nginx.conf`. This is a hash (dictionary) where keys are nginx config options and values are the option's value. |
| `nginx_default_redirect_uri` | undefined | On EL, or with `nginx_source: nginx.org`, a default `server {}` is enabled. This option controls what URI the default server should be redirected to. nginx variables are supported. |
| `nginx_enable_default_server` | `true` | Enable/disable the default `server {}` on EL, or with `nginx_source: nginx.org`. |
| `nginx_conf_dir` | `/etc/nginx` | nginx configuration directory |
| `nginx_conf_user` | `nginx` (`www` on SmartOS) | User to run nginx as. Ignored on Debian-based systems unless `nginx_source` is `nginx.org`. |
| `nginx_conf_group` | group with the same name as the user (`www` on SmartOS) | Group to run nginx as. Ignored on Debian-based systems unless `nginx_source` is `nginx.org`. |

### Installing from nginx.org

With `nginx_source: nginx.org`, the role configures the nginx.org `stable` or `mainline` repository and installs nginx
from it. On Debian-based systems, APT is configured to prefer packages from the nginx.org repository.

This is only supported for new installations. On a host where nginx is already installed from the distribution's
packages, that nginx may be left in place. Changing `nginx_source` back to `os` does not remove the nginx.org repository
or, on Debian-based systems, the APT preference for it. If a run is interrupted after the nginx.org repository is added,
run `apt-get update` on the host before running the role again.

Note that the nginx.org packages do not follow distribution conventions for configuration and layout. However, this role
does configure Debian-style `/etc/nginx/sites-{available,enabled}` include directories regardless of how or on what OS
nginx is installed. On Debian-based systems, nginx.org packages are configured to run as the `nginx` user rather than
`www-data` unless `nginx_conf_user` is set.

#### Dynamic modules

Dynamic modules must be built for the exact nginx version they are loaded into, and packages built with
[pkg-oss][pkg-oss] depend on that version. Modules from the nginx.org repository are upgraded alongside nginx. Modules
from elsewhere should be published to a repository that is updated whenever nginx.org releases a new nginx, otherwise
nginx cannot be upgraded until the matching module is available. Configure that repository before running the
role, and install the module with `nginx_extra_packages` so that it is installed in the same transaction as nginx:

```yaml
nginx_source: nginx.org
nginx_extra_packages:
  - nginx-module-upload
nginx_load_modules:
  - path: ngx_http_upload_module.so
```

[pkg-oss]: https://github.com/nginx/pkg-oss

### SSL Configuration

The `nginx_conf_ssl_certificate` and `nginx_conf_ssl_certificate_key` variables control the use of SSL. If unset, SSL
will not be enabled.

The role attempts to implement SSL options specified by the best-practice [Mozilla SSL Configuration
Generator][mozconfig] tool, with the following caveats:

- The configuration is not pulled live from the configurator, and is based on nginx 1.14.1 and OpenSSL 1.1.1
- Only `http {}` section options are set by the role, options for the `server {}` section (such as the HSTS header) need
  to be set in your server templates (`nginx_ssl_servers`)
- The "old" generator profile is not supported due to being insecure (if you want it, it can be configured manually)
- `ssl_protocols` is set even if you choose to disable the configurator profile since TLS < 1.2 are insecure but remain
  enabled by default in the compiled-in nginx defaults. If you truly desire the compiled-in default, set
  `nginx_conf_ssl_protocols` to `null`, or set an explicit list.
- `ssl_session_timeout` is decreased based on [this discussion](https://github.com/mozilla/server-side-tls/issues/198)

[mozconfig]: https://ssl-config.mozilla.org/

### Common SSL Configuration options

| name | default | description |
| --- | --- | --- |
| `nginx_ssl_config_profile` | `default` | Which Mozilla SSL Configuration Generator profile to use (`modern`, `intermediate`), or `default` to disable profile defaults. |
| `nginx_ssl_conf_dir` | `{{ nginx_conf_dir }}/ssl` | Remote directory where SSL certificates, keys, and other SSL-related files will be copied to. |
| `nginx_conf_ssl_certificate` | undefined | File name of the SSL certificate. |
| `nginx_conf_ssl_certificate_key` | undefined | File name of the SSL private key. |
| `nginx_conf_ssl_trusted_certificate`| undefined | File name of trusted certificates for OCSP stapling. |
| `nginx_conf_ssl_protocols` | determined by profile | The `ssl_protocols` option in `nginx.conf`, this is a *list*. |
| `nginx_conf_ssl_ciphers` | determined by profile | The `ssl_ciphers` option in `nginx.conf`, this is a *list*. |

### External SSL Configuration

In this mode, this role passes execution to an external role at the appropriate point (in between configuring non-SSL
and SSL options and servers) so that SSL certificates can be installed. This allows the use of (for example)
[usegalaxy_eu.certbot][usegalaxy_eu-certbot] to obtain certificates from [Let's Encrypt][lets-encrypt], which typically
must run after nginx is set up and running on port 80, but before nginx attempts to use SSL (since until Certbot runs,
the certs that nginx expects do not exist yet).

The `nginx_conf_ssl_certificate` and `nginx_conf_ssl_certificate_key` variables should be set to absolute paths when
using this mode.

| name | default | description |
| --- | --- | --- |
| `nginx_ssl_role` | undefined | Role to run to set up SSL. See also `nginx_ssl_servers`. |

[usegalaxy_eu-certbot]: https://github.com/usegalaxy-eu/ansible-certbot/
[lets-encrypt]: https://letsencrypt.org/

### Playbook SSL Configuration

If `nginx_ssl_role` is unset, you can use this role to copy your certificate and key from the playbook.

Prior versions of this role expected SSL key contents to be found in a dictionary named `sslkeys`. Beginning with 
version 1.0.0, keys should be (vaulted) files in the playbook. **This is a breaking change in version 1.0.0.**

| name | default | description |
| --- | --- | --- |
| `nginx_ssl_src_dir` | `files/ssl` | Playbook directory that will be searched for certificate and key files. |

If the `nginx_conf_ssl_certificate` and `nginx_conf_ssl_certificate_key` variables are absolute paths, it is assumed
that they are managed by something other than this role and are expected to already exist on the remote host. Otherwise,
they will be copied from the playbook to `nginx_ssl_conf_dir`.

### SELinux

If SELinux is in enforcing mode, several additional actions will be taken:

- If `certbot_well_known_root` is set, it will be updated to allow the type `httpd_sys_content_t` permissions on all subdirectories
- If `nginx_selinux_allow_local_connections` is enabled (default: `false`), allow nginx to connect to localhost
- Any SELinux booleans listed in `nginx_selinux_booleans` (default: `[]`) are enabled persistently, e.g.
  `httpd_use_nfs` to allow nginx to serve files from NFS (such as Galaxy datasets via `X-Accel-Redirect`)

## Dependencies

- If `pkgin` is the package manager, install `community.general` on the controller.
- If SELinux is enabled on the target, install both collections on the controller with
  `ansible-galaxy collection install community.general ansible.posix`.

## Example Playbook

Here are a few playbook examples depending on where you're getting your certificates

### Local SSL Certificates

Install nginx with SSL certs copied from the playbook at `{{ playbook_dir }}/files/ssl/snakeoil_{cert,privatekey}.pem`):


```yaml
- name: Install and configure nginx
  hosts: webservers
  vars:
    nginx_conf_ssl_certificate: snakeoil_cert.pem
    nginx_conf_ssl_certificate_key: snakeoil_privatekey.pem
    nginx_servers:
      - vhost1
      - vhost2
    nginx_conf_http:
      client_max_body_size: 1g
  roles:
    - galaxyproject.nginx
```

### Let's Encrypt

Install nginx with SSL certs obtained from Let's Encrypt with Certbot using [usegalaxy_eu.certbot][usegalaxy_eu-certbot]:


```yaml
- name: Install and configure nginx
  hosts: webservers
  vars:
    nginx_conf_ssl_certificate: /etc/ssl/certs/fullchain.pem
    nginx_conf_ssl_certificate_key: /etc/ssl/private/private.pem
    nginx_servers:
      - vhost1
      - vhost2
    nginx_ssl_servers:
      - vhost1_ssl
      - vhost2_ssl
    nginx_conf_http:
      client_max_body_size: 1g
    nginx_ssl_role: usegalaxy_eu.certbot
    certbot_auth_method: --webroot
    certbot_domains:
      - vhost1.example.org
      - vhost2.example.org
    certbot_admin_email: webmaster@example.org
    certbot_agree_tos: --agree-tos
    certbot_well_known_root: /var/www/_well-known_root
    certbot_post_renewal: |
      systemctl restart nginx || true
  roles:
    - galaxyproject.nginx
```

In `templates/nginx/vhost1.j2` and `templates/nginx/vhost2.j2`, be sure to add something like:

```nginx
server {
    location /.well-known/ {
        root {{ certbot_well_known_root }};
    }
}
```

### Self-Signed Certs

Install nginx and use a generated and self-signed SSL certificate (good option for testing secured services behind a firewall)

```yaml
- name: Install and configure nginx
  hosts: webservers
  vars:
    nginx_servers:
      - vhost1
      - vhost2
    nginx_ssl_servers:
      - vhost1_ssl
      - vhost2_ssl
    nginx_conf_http:
      client_max_body_size: 1g
    nginx_ssl_role: galaxyproject.self_signed_certs
    openssl_domains: # Identical behaviour to certbot_domains
      - vhost1.example.org
      - vhost2.example.org
    # These can be set to wherever you want your certificates and PK stored.
    nginx_conf_ssl_certificate_key: /etc/ssl/private/{{ openssl_domains[0] }}.pem
    nginx_conf_ssl_certificate: /etc/ssl/certs/{{ openssl_domains[0] }}.crt
  roles:
    - galaxyproject.nginx
```

License
-------

[Academic Free License ("AFL") v. 3.0][afl]

[afl]: http://opensource.org/licenses/AFL-3.0

Author Information
------------------

- [Nate Coraor](https://github.com/natefoo)
- [Helena Rasche](https://github.com/hexylena)
