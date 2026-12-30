# Same query after the fix: cast the number, allowlist the column
template: SELECT * FROM users WHERE name = '{name}' AND age > {age} ORDER BY {col}
dialect: standard
name = quote_escape
age = int_cast
col = allowlist:name,age
