"""Fixed inputs for APIs with process-local state. Each case has a fresh worker."""

VECTORS = {}


def add(module, name, label, code):
    VECTORS.setdefault(name, (module, []))[1].append((str(label), code))


for t in (0, 946684800, 1700000000):
    init = f"time_t stamp={t}; struct tm buf={{0}}; "
    for name in ("gmtime", "gmtime_r", "localtime", "localtime_r"):
        args = "&stamp, &buf" if name.endswith("_r") else "&stamp"
        add(
            "time",
            name,
            t,
            init + f"struct tm *p={name}({args}); if (!p) return 3; "
            'printf("%d-%d-%d %d:%d:%d %d %d", p->tm_year,p->tm_mon,p->tm_mday,'
            "p->tm_hour,p->tm_min,p->tm_sec,p->tm_wday,p->tm_yday);",
        )
    for name in ("asctime", "asctime_r", "ctime", "ctime_r"):
        args = "gmtime(&stamp)" if name.startswith("as") else "&stamp"
        if name.endswith("_r"):
            args += ",text"
        add(
            "time",
            name,
            t,
            init + f"char text[64]; char *p={name}({args}); "
            'printf("%s",p ? p : "NULL");',
        )
    for name in ("mktime", "timegm"):
        add(
            "time",
            name,
            t,
            init + f'gmtime_r(&stamp,&buf); printf("%jd",(intmax_t){name}(&buf));',
        )
    add("time", "difftime", t, init + 'printf("%.0f",difftime(stamp,86400));')
    for name in ("strftime", "strftime_l", "wcsftime", "wcsftime_l"):
        kind, pre, fmt = (
            ("wchar_t", "L", "ls") if name.startswith("w") else ("char", "", "s")
        )
        extra = ",loc" if name.endswith("_l") else ""
        add(
            "time",
            name,
            t,
            init
            + f'{kind} s[64]={{0}}; size_t n={name}(s,64,{pre}"%Y-%m-%d",gmtime(&stamp){extra}); '
            f'printf("%zu,%{fmt}",n,s);',
        )

for text in ("1970-01-01", "2000-02-29", "2023-11-14"):
    add(
        "time",
        "strptime",
        text,
        f'struct tm tm={{0}}; char *r=strptime("{text}","%Y-%m-%d",&tm); '
        'printf("%d,%d,%d,%d",r!=NULL,tm.tm_year,tm.tm_mon,tm.tm_mday);',
    )

for n in (1, 3, 8):
    data = "abcdefgh"
    file_init = f'FILE *f=tmpfile(); if(!f || fwrite("{data}",1,{n},f)!={n}) return 3; rewind(f); '
    for name in ["fgetc", "getc", "fgetc_unlocked", "getc_unlocked"]:
        add(
            "stdio",
            name,
            n,
            file_init + f'fseek(f,{n}-1,SEEK_SET); printf("%d",({name})(f));',
        )
    for name in ["fread", "fread_unlocked", "fgets", "fgets_unlocked"]:
        expr = f"({name})(b,1,8,f)" if "read" in name else f"(({name})(b,9,f)!=NULL)"
        add(
            "stdio",
            name,
            n,
            file_init + f'char b[10]={{0}}; int count={expr}; printf("%d,%s",count,b);',
        )
    for name in [
        "fwrite",
        "fwrite_unlocked",
        "fputs",
        "fputs_unlocked",
        "fputc",
        "putc",
        "putc_unlocked",
        "fputc_unlocked",
    ]:
        if "write" in name:
            args = f'"{data}",1,{n},f'
        elif "puts" in name:
            args = f'"{data[:n]}",f'
        else:
            args = f"{n}+64,f"
        add(
            "stdio",
            name,
            n,
            f"FILE *f=tmpfile(); if (!f) return 3; int ret=({name})({args}); "
            'rewind(f); char b[10]={0}; size_t len=fread(b,1,8,f); printf("%d,%zu,%s",ret,len,b);',
        )
    for name in ("ftell", "ftello", "fseek", "fseeko", "rewind", "ungetc"):
        stmt = {
            "rewind": "rewind(f); long r=ftell(f);",
            "ungetc": f"int r=ungetc({64 + n},f);",
        }.get(name)
        if not stmt:
            stmt = (
                f"long r={name}(f,{n - 1},SEEK_SET);"
                if "seek" in name
                else f"long r={name}(f);"
            )
        add(
            "stdio",
            name,
            n,
            file_init + f'fseek(f,{n},SEEK_SET); {stmt} printf("%ld,%d",r,fgetc(f));',
        )
    for name in ("getline", "getdelim"):
        args = "&s,&cap,f" if name == "getline" else "&s,&cap,'c',f"
        add(
            "stdio",
            name,
            n,
            file_init + f"char *s=NULL; size_t cap=0; ssize_t r={name}({args}); "
            'printf("%zd,%s",r,s?s:"NULL"); free(s);',
        )
    for name in ("fgetpos", "fsetpos", "fclose", "fflush", "fflush_unlocked"):
        if name in ("fgetpos", "fsetpos"):
            stmt = f'fpos_t p; fseek(f,{n}-1,SEEK_SET); int r=fgetpos(f,&p); if (r) return 3; rewind(f); int s=fsetpos(f,&p); printf("%d,%d,%d",r,s,fgetc(f));'
        else:
            stmt = f'printf("%d",({name})(f));'
        add("stdio", name, n, file_init + stmt)
    for name in ("feof", "feof_unlocked", "clearerr", "clearerr_unlocked"):
        stmt = (
            f'({name})(f); printf("%d",!!feof(f));'
            if name.startswith("clear")
            else f'printf("%d",!!({name})(f));'
        )
        add(
            "stdio",
            name,
            n,
            file_init + f"fseek(f,{n}-1,SEEK_SET); fgetc(f); fgetc(f); {stmt}",
        )
    for name in ("fmemopen", "open_memstream", "open_wmemstream"):
        if name == "fmemopen":
            stmt = f'char b[]="{data}"; FILE *f=fmemopen(b,{n},"r"); if(!f) return 3; char s[9]={{0}}; size_t len=fread(s,1,8,f); printf("%zu,%s",len,s);'
        else:
            kind, fn, pre, fmt = (
                ("wchar_t", "fputws", "L", "ls")
                if "wmem" in name
                else ("char", "fputs", "", "s")
            )
            stmt = f'{kind} *s=NULL; size_t len; FILE *f={name}(&s,&len); if(!f) return 3; {fn}({pre}"{data[:n]}",f); if(fclose(f)) return 3; printf("%zu,%{fmt}",len,s); free(s);'
        add("stdio", name, n, stmt)
    for name in ("fprintf", "fscanf", "dprintf"):
        if name == "fscanf":
            code = f'fprintf(f,"%d",{n}); rewind(f); int v=0; int r=fscanf(f,"%d",&v); printf("%d,%d",r,v);'
        else:
            stream = "f" if name == "fprintf" else "fileno(f)"
            code = f'int r={name}({stream},"%03d",{n}); rewind(f); char b[5]={{0}}; fread(b,1,4,f); printf("%d,%s",r,b);'
        add("stdio", name, n, "FILE *f=tmpfile(); if(!f) return 3; " + code)
    initial = f'int fd=open("sample",O_RDWR|O_CREAT|O_EXCL,0600); if(fd<0 || write(fd,"{data}",{n})!={n}) return 3; '
    for name in (
        "read",
        "pread",
        "readv",
        "preadv",
        "write",
        "pwrite",
        "writev",
        "pwritev",
    ):
        vector = name.endswith("v")
        writing = "write" in name
        call = (
            f"{name}(fd,"
            + ("&v,1" if vector else f"b,{n}")
            + (",0" if name.startswith("p") else "")
            + ")"
        )
        init = '"ABCDEFGH"' if writing else "{0}"
        post = "memset(b,0,sizeof b); pread(fd,b,8,0);" if writing else ""
        add(
            "filesystem",
            name,
            n,
            initial
            + f'char b[9]={init}; struct iovec v={{b,{n}}}; lseek(fd,0,SEEK_SET); ssize_t r={call}; {post} printf("%zd,%s",r,b);',
        )
    for name, call in {
        "stat": 'stat("sample",&st)',
        "lstat": 'lstat("sample",&st)',
        "fstat": "fstat(fd,&st)",
        "fstatat": 'fstatat(AT_FDCWD,"sample",&st,0)',
    }.items():
        add(
            "filesystem",
            name,
            n,
            initial
            + f'struct stat st={{0}}; int r={call}; printf("%d,%jd",r,(intmax_t)st.st_size);',
        )
    for name in ("ftruncate", "truncate"):
        dest = "fd" if name.startswith("f") else '"sample"'
        add(
            "filesystem",
            name,
            n,
            initial
            + f'int r={name}({dest},{n + 1}); printf("%d,%jd",r,(intmax_t)lseek(fd,0,SEEK_END));',
        )
    add(
        "filesystem",
        "lseek",
        n,
        initial + 'printf("%jd",(intmax_t)lseek(fd,-1,SEEK_END));',
    )
    for name in (
        "mkdir",
        "mkdirat",
        "unlink",
        "unlinkat",
        "remove",
        "rename",
        "renameat",
        "link",
        "linkat",
        "symlink",
        "symlinkat",
        "access",
        "faccessat",
        "open",
        "openat",
    ):
        dst = f'"part{n}"'
        args = {
            "mkdir": f"{dst},0700",
            "mkdirat": f"AT_FDCWD,{dst},0700",
            "unlink": '"sample"',
            "unlinkat": 'AT_FDCWD,"sample",0',
            "remove": '"sample"',
            "rename": f'"sample",{dst}',
            "renameat": f'AT_FDCWD,"sample",AT_FDCWD,{dst}',
            "link": f'"sample",{dst}',
            "linkat": f'AT_FDCWD,"sample",AT_FDCWD,{dst},0',
            "symlink": f'"sample",{dst}',
            "symlinkat": f'"sample",AT_FDCWD,{dst}',
            "access": '"sample",R_OK',
            "faccessat": 'AT_FDCWD,"sample",R_OK,0',
            "open": '"sample",O_RDONLY',
            "openat": 'AT_FDCWD,"sample",O_RDONLY',
        }[name]
        ret = "r>=0" if name.startswith("open") else "r"
        add(
            "filesystem",
            name,
            n,
            initial + f'int r={name}({args}); printf("%d", {ret});',
        )
    for name in (
        "malloc",
        "calloc",
        "realloc",
        "reallocarray",
        "aligned_alloc",
        "posix_memalign",
        "memalign",
    ):
        expr = {
            "malloc": f"malloc({n})",
            "calloc": f"calloc({n},1)",
            "realloc": f"realloc(NULL,{n})",
            "reallocarray": f"reallocarray(NULL,{n},1)",
            "aligned_alloc": f"aligned_alloc(16,{16 * n})",
            "memalign": f"memalign(16,{n})",
        }.get(name)
        stmt = (
            f"void *p={expr}; int r=0;"
            if expr
            else f"void *p=NULL; int r=posix_memalign(&p,16,{n});"
        )
        if name in ("posix_memalign", "aligned_alloc", "memalign"):
            stmt += 'printf("%d,%d,%zu",r,p!=NULL,(size_t)((uintptr_t)p%16));'
        else:
            stmt += 'printf("%d",p!=NULL);'
        add("memory", name, n, stmt + "free(p);")

for text in ("apple", "abc", "cab"):
    add("pattern", "fnmatch", text, f'printf("%d",fnmatch("a*e","{text}",0)==0);')
    for name in ("regcomp", "regexec"):
        code = f'regex_t r; int ret=regcomp(&r,"{text}",REG_EXTENDED);'
        if name == "regexec":
            code += 'if(ret) return 3; regmatch_t m={0}; ret=regexec(&r,"abc",1,&m,0); printf("%d,%jd,%jd",ret==0,(intmax_t)m.rm_so,(intmax_t)m.rm_eo);'
        else:
            code += 'printf("%d",ret);'
        add("pattern", name, text, code)
    for name in ("getenv", "secure_getenv", "setenv", "unsetenv", "putenv"):
        stmt = f'char pair[]="EXAMPLE={text}"; '
        if name in ("setenv", "putenv"):
            stmt += (
                f'int r=setenv("EXAMPLE","{text}",1);'
                if name == "setenv"
                else "int r=putenv(pair);"
            )
        else:
            stmt += "if(putenv(pair)) return 3;"
            stmt += 'int r=unsetenv("EXAMPLE");' if name == "unsetenv" else "int r=0;"
        get = "secure_getenv" if name == "secure_getenv" else "getenv"
        add(
            "system",
            name,
            text,
            stmt + f'char *p={get}("EXAMPLE"); printf("%d,%s",r,p?p:"NULL");',
        )
    for name in ("crypt", "crypt_r"):
        salt = "$5$rounds=1000$salt$"
        extra = ",&state" if name == "crypt_r" else ""
        add(
            "crypt",
            name,
            text,
            f'struct crypt_data state={{0}}; char *p={name}("{text}","{salt}"{extra}); printf("%s",p?p:"NULL");',
        )

for signum in ("SIGUSR1", "SIGUSR2", "SIGTERM"):
    for name, expr in [
        ("sigemptyset", "sigemptyset(&s)"),
        ("sigfillset", "sigfillset(&s)"),
        ("sigaddset", f"sigaddset(&s,{signum})"),
        ("sigdelset", f"sigdelset(&s,{signum})"),
        ("sigismember", f"sigismember(&s,{signum})"),
    ]:
        init = "sigemptyset" if name in ("sigaddset", "sigfillset") else "sigfillset"
        add(
            "signal",
            name,
            signum,
            f'sigset_t s; {init}(&s); int ret={expr}; printf("%d,%d",ret,sigismember(&s,{signum}));',
        )

for addr in ("127.0.0.1", "192.0.2.1", "198.51.100.3"):
    for name in ("inet_pton", "inet_aton", "inet_addr", "inet_ntop", "inet_ntoa"):
        if name == "inet_addr":
            stmt = f'printf("%u",ntohl(inet_addr("{addr}")));'
        elif name in ("inet_pton", "inet_aton"):
            args = f'AF_INET,"{addr}",&a' if name == "inet_pton" else f'"{addr}",&a'
            stmt = f'struct in_addr a={{0}}; int r={name}({args}); printf("%d,%u",r,ntohl(a.s_addr));'
        else:
            call = (
                "inet_ntop(AF_INET,&a,b,sizeof b)"
                if name == "inet_ntop"
                else "inet_ntoa(a)"
            )
            stmt = f'struct in_addr a; char b[64]; if(inet_pton(AF_INET,"{addr}",&a)!=1) return 3; const char *p={call}; printf("%s",p?p:"NULL");'
        add("address", name, addr, stmt)
