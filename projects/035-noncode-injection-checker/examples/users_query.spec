# Search endpoint as written today
template: SELECT * FROM users WHERE name = '{name}' AND age > {age} ORDER BY {col}
dialect: standard
name = quote_escape
age = raw
col = raw
