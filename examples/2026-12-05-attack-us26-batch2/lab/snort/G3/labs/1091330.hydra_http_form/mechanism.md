# Mechanism: THC Hydra web-login brute force (default and custom User-Agent) and human logins

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success.
