(in-package #:cl-ssl-lisp-tests)

(def-suite asn1-suite
  :description "ASN.1 parser tests")

(in-suite asn1-suite)

(test parse-tag
  "Test ASN.1 tag parsing"
  (let ((bytes #(#x02)))
    (multiple-value-bind (tag consumed)
        (cl-ssl.asn1::read-tag bytes 0)
      (is (= consumed 1))
      (is (= (cl-ssl.asn1::asn1-tag-number tag) 2))
      (is (= (cl-ssl.asn1::asn1-tag-class tag) 0))
      (is (not (cl-ssl.asn1::asn1-tag-constructed tag))))))

(test parse-length
  "Test ASN.1 length parsing"
  (let ((bytes #(#x05)))
    (multiple-value-bind (length consumed)
        (cl-ssl.asn1::read-length bytes 0)
      (is (= consumed 1))
      (is (= length 5))))
  (let ((bytes #(#x82 #x01 #x00)))
    (multiple-value-bind (length consumed)
        (cl-ssl.asn1::read-length bytes 0)
      (is (= consumed 3))
      (is (= length 256)))))

(test parse-integer
  "Test ASN.1 INTEGER parsing"
  (let ((bytes #(#x02 #x01 #x05)))
    (multiple-value-bind (element consumed)
        (cl-ssl.asn1:parse-asn1 bytes 0)
      (is (= consumed 3))
      (is (= (cl-ssl.asn1:asn1-integer element) 5)))))

(test parse-sequence
  "Test ASN.1 SEQUENCE parsing"
  (let ((bytes #(#x30 #x06 #x02 #x01 #x05 #x02 #x01 #x0A)))
    (multiple-value-bind (element consumed)
        (cl-ssl.asn1:parse-asn1-sequence bytes 0)
      (is (= consumed 8))
      (is (cl-ssl.asn1:asn1-tag-constructed (cl-ssl.asn1:asn1-element-tag element)))
      (is (= (length (cl-ssl.asn1:asn1-sequence element)) 2)))))

(test parse-octet-string
  "Test ASN.1 OCTET STRING parsing"
  (let ((bytes #(#x04 #x03 #x01 #x02 #x03)))
    (multiple-value-bind (element consumed)
        (cl-ssl.asn1:parse-asn1 bytes 0)
      (is (= consumed 5))
      (is (equalp (cl-ssl.asn1:asn1-octet-string element) #(#x01 #x02 #x03))))))
