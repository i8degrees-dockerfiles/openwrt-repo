---
created: 2026-12-26T02:28:05-0600
modified: 2026-12-26T08:32:44+05:00
author: ["Jeffrey Carpenter", "jeff@479831.xyz"]
---

# dir-index

## related projects

- [openwrt-builder](https://github.com/i8degrees/openwrt-builder.git)

## usage

```shell
# This step is optional only if the network already exists
docker network create nginx-proxy
# compile our Dockerfile into a container that we can run
make # recreate is the default target
# usage info
make help
```

```shell
# Check for errors
make logs
```

```shell
# Verify whether or not the dir-index is live
curl -Lv http://localhost:8099/
```

The first few lines of HTML should look something like this:

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Index of /</title>
<style>/* dir-index.css:jeff */
```

Check the response headers by executing 
`curl -I http://localhost:8099/snapshots/targets/bcm53xx/generic/`. The output
should produce something like the following: 

```shell
HTTP/1.1 200 OK
Server: nginx
Date: Sat, 26 Dec 2026 08:03:07 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 4969
Connection: keep-alive
X-Cache-Status: HIT
```

### disable cache

#### run-time cache toggle

Two simple methods for turning the proxy cache off that
work at run-time -- this is perfect for development.

```shell
curl -H "X-NoCache: 1" http://localhost:8099/
```

Or by passing a query parameter `nocache=1`:

```shell
http://localhost:8099/?nocache=1
```

#### permanent cache toggle

*WIP* If one needs to turn the proxy caching off at the server
level (`nginx` daemon), you can do something like this:

```shell
# /etc/nginx/conf.d/cache_off.conf
```

